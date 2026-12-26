"""MCP 桥：把外部 MCP（Model Context Protocol）服务器的工具接入 Camty 适配器体系。

Streamable HTTP transport：JSON-RPC 2.0 POST 到 MCP endpoint；stdio transport：
拉起子进程按行收发 JSON-RPC。交战配置：
  mcp_servers:
    - name: burp
      url: http://127.0.0.1:9876/mcp
      token: ""            # 可选 Bearer
启动时 MCPBridge.discover(registry) 拉工具清单 → 每个 MCP tool 生成
"mcp:<server>:<tool>" 适配器薄壳，LLM worker / Deterministic 步骤统一调用。
平台库（camty.platform）里启用的 mcp_servers 也会自动并入引擎 registry。
"""

from __future__ import annotations

import json
import os
import subprocess
import threading
import urllib.request

PROTOCOL_VERSION = "2025-06-18"


def _post(url: str, payload: dict, token: str = "", timeout: float = 60.0,
          headers: dict | None = None) -> dict:
    hdrs = {"Content-Type": "application/json",
            "Accept": "application/json, text/event-stream"}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    for k, v in (headers or {}).items():
        if k and v:
            hdrs[str(k)] = str(v)
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode("utf-8"), headers=hdrs, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", "replace")
        # Streamable HTTP：可能返回 SSE（event/data 行）或裸 JSON
        if raw.lstrip().startswith("{"):
            return json.loads(raw)
        for line in raw.splitlines():
            if line.startswith("data:"):
                return json.loads(line[5:].strip())
        raise MCPError(f"MCP 响应不可解析: {raw[:200]}")


class MCPError(RuntimeError):
    pass


class MCPClient:
    """单 MCP 服务器的 JSON-RPC 客户端（initialize → tools/list → tools/call）。"""

    def __init__(self, name: str, url: str, token: str = "", headers: dict | None = None):
        self.name = name
        self.url = url
        self.token = token
        self.headers = dict(headers or {})
        self.session_id = ""
        self._next_id = 0
        self.client_info = {"name": "camty", "version": "0.4"}

    def _rpc(self, method: str, params: dict | None = None, timeout: float = 60.0) -> dict:
        self._next_id += 1
        payload = {"jsonrpc": "2.0", "id": self._next_id, "method": method}
        if params is not None:
            payload["params"] = params
        out = _post(self.url, payload, self.token, timeout, self.headers)
        if "error" in out:
            raise MCPError(f"MCP {method} 错误: {out['error']}")
        return out.get("result", {})

    def initialize(self) -> dict:
        result = self._rpc("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "clientInfo": self.client_info,
        })
        # Streamable HTTP 会话：服务端经 Mcp-Session-Id 头下发——urllib 层已透明，
        # 需要显式会话的服务器由后续请求自行处理；初始化通知按协议发出。
        try:
            _post(self.url, {"jsonrpc": "2.0", "method": "notifications/initialized"},
                  self.token, timeout=10, headers=self.headers)
        except Exception:  # noqa: BLE001 - 通知失败不阻塞（部分实现无需）
            pass
        return result

    def list_tools(self) -> list[dict]:
        result = self._rpc("tools/list", {})
        return result.get("tools", [])

    def call_tool(self, name: str, arguments: dict) -> str:
        result = self._rpc("tools/call", {"name": name, "arguments": arguments})
        contents = result.get("content", [])
        parts = []
        for c in contents:
            if isinstance(c, dict):
                parts.append(str(c.get("text", c.get("image", "")) if not c.get("type")
                                 or c.get("type") == "text" else f"[{c.get('type')}]"))
        if result.get("isError"):
            raise MCPError(f"MCP 工具错误: {''.join(parts)[:300]}")
        return "".join(parts) or json.dumps(result, ensure_ascii=False)


class StdioMCPClient:
    """stdio transport：拉起子进程，按行发送 JSON-RPC（newline-delimited）。"""

    def __init__(self, name: str, command: str, args: list[str] | None = None,
                 env: dict | None = None):
        self.name = name
        self.command = command
        self.args = list(args or [])
        self.env = dict(env or {})
        self._proc: subprocess.Popen | None = None
        self._next_id = 0
        self._lock = threading.Lock()
        self.client_info = {"name": "camty", "version": "0.4"}

    def _start(self) -> None:
        if self._proc is not None:
            return
        env = os.environ.copy()
        for k, v in self.env.items():
            env[str(k)] = str(v)
        self._proc = subprocess.Popen(
            [self.command] + self.args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace",
            env=env, bufsize=1)

    def _rpc(self, method: str, params: dict | None = None, timeout: float = 60.0) -> dict:
        with self._lock:
            self._start()
            assert self._proc and self._proc.stdin and self._proc.stdout
            self._next_id += 1
            rid = self._next_id
            payload = {"jsonrpc": "2.0", "id": rid, "method": method}
            if params is not None:
                payload["params"] = params
            self._proc.stdin.write(json.dumps(payload, ensure_ascii=False) + "\n")
            self._proc.stdin.flush()
            for line in self._proc.stdout:
                line = line.strip()
                if not line:
                    continue
                try:
                    out = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if out.get("id") != rid:
                    continue
                if "error" in out:
                    raise MCPError(f"MCP {method} 错误: {out['error']}")
                return out.get("result", {})
            raise MCPError(f"MCP {method} 无响应（进程已退出）")

    def initialize(self) -> dict:
        result = self._rpc("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "clientInfo": self.client_info,
        })
        try:
            with self._lock:
                if self._proc and self._proc.stdin:
                    self._proc.stdin.write(json.dumps(
                        {"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
                    self._proc.stdin.flush()
        except Exception:  # noqa: BLE001
            pass
        return result

    def list_tools(self) -> list[dict]:
        return self._rpc("tools/list", {}).get("tools", [])

    def call_tool(self, name: str, arguments: dict) -> str:
        result = self._rpc("tools/call", {"name": name, "arguments": arguments})
        contents = result.get("content", [])
        parts = [str(c.get("text", "")) if isinstance(c, dict) else str(c) for c in contents]
        if result.get("isError"):
            raise MCPError(f"MCP 工具错误: {''.join(parts)[:300]}")
        return "".join(parts) or json.dumps(result, ensure_ascii=False)

    def close(self) -> None:
        if self._proc is not None:
            try:
                self._proc.terminate()
            except OSError:
                pass
            self._proc = None


def make_client(server: dict):
    """按服务器配置构造客户端（http 默认，stdio 可选）。"""
    transport = str(server.get("transport", "http") or "http").lower()
    name = str(server.get("name", "mcp"))
    if transport == "stdio":
        args = server.get("args") or []
        if isinstance(args, str):
            args = args.split()
        env = server.get("env") or {}
        if isinstance(env, str):
            try:
                env = json.loads(env)
            except json.JSONDecodeError:
                env = {}
        return StdioMCPClient(name, str(server.get("command", "")), list(args), env)
    return MCPClient(name, str(server.get("url", "")), str(server.get("token", "")),
                     headers=server.get("headers") if isinstance(server.get("headers"), dict) else None)


def build_adapters(client) -> list:
    """MCP 工具清单 → Camty ToolAdapter 薄壳列表。"""
    from camty.adapters.base import ToolAdapter, ToolResult

    client.initialize()
    tools = client.list_tools()
    adapters = []
    for tool in tools:
        name = str(tool.get("name", "")).strip()
        if not name:
            continue
        mcp_client_ref = client

        class MCPToolAdapter(ToolAdapter):
            def __init__(self, tool_name: str, desc: str, schema: dict):
                self.name = f"mcp:{client.name}:{tool_name}"
                self.description = f"[MCP:{client.name}] {desc or tool_name}"
                self.schema = schema

            def available(self) -> bool:
                return True

            def tool_schema(self) -> dict:
                return self.schema or {"type": "object", "properties": {}}

            def run(self, args: dict, ctx) -> ToolResult:
                try:
                    output = mcp_client_ref.call_tool(self.name.rsplit(":", 1)[-1], args)
                except MCPError as exc:
                    return ToolResult(summary=f"MCP 调用失败: {exc}", data={})
                evidence = ctx.save_evidence(self.name, output[:8000])
                ctx.audit.record(self.name, args, ok=True,
                                 note=output[:80])
                return ToolResult(summary=output[:200] or "（空输出）",
                                  data={"output": output[:4000]},
                                  evidence=evidence)

        adapters.append(MCPToolAdapter(name, str(tool.get("description", "")),
                                       tool.get("inputSchema") or {}))
    return adapters


def _platform_servers() -> list[dict]:
    """平台库启用的 MCP 服务器（无平台库/无记录返回空）。"""
    try:
        from camty import platform

        store = platform.existing_store()
        if store is None:
            return []
        try:
            return [s for s in store.mcp_servers() if s.get("enabled", True)]
        finally:
            store.close()
    except Exception:  # noqa: BLE001
        return []


def attach(cfg: dict, registry: dict) -> list:
    """交战配置 mcp_servers + 平台库启用的 MCP 服务器 → 发现工具并入 registry。"""
    added = []
    servers = list(cfg.get("mcp_servers") or [])
    existing_names = {str(s.get("name", "mcp")) for s in servers}
    for s in _platform_servers():
        if s.get("name") not in existing_names:
            servers.append(s)
    for server in servers:
        if server.get("enabled") is False:
            continue
        client = make_client(server)
        try:
            for adapter in build_adapters(client):
                if adapter.name not in registry:
                    registry[adapter.name] = adapter
                    added.append(adapter.name)
        except (MCPError, OSError, KeyError, ValueError) as exc:
            print(f"[mcp] {server.get('name')} 接入失败: {exc}")
    if added:
        print(f"[mcp] 接入 {len(added)} 个 MCP 工具: {added[:6]}{'…' if len(added) > 6 else ''}")
    return added


def discover(server: dict) -> dict:
    """连接一个 MCP 服务器并返回工具清单（控制台「刷新工具」用）。"""
    client = make_client(server)
    try:
        tools = build_adapters(client)
        return {"ok": True, "tools": [
            {"name": a.name.rsplit(":", 1)[-1], "full_name": a.name,
             "description": a.description} for a in tools]}
    except (MCPError, OSError, KeyError, ValueError) as exc:
        return {"ok": False, "error": str(exc)[:300], "tools": []}
