"""Burp Collaborator OOB 适配器（经本地 Burp 桥接生成载荷并轮询交互）。

依赖本机 Burp Suite Professional 加载 CollaboratorBridge 扩展（tools/burp_collab_bridge），
桥接默认监听 http://127.0.0.1:8777（可用 CAMTY_COLLAB_BRIDGE 覆盖）：
  GET /new          -> 生成 Collaborator 载荷（payload / id / server）
  GET /interactions -> 拉取该客户端的全部交互

用途：OOB SQLi（Oracle XXE/UTL_HTTP 等）外带数据——先 new 取载荷域名，
把载荷拼进注入语句，再 poll 取回 DNS/HTTP 交互；外带的数据出现在交互 id/域名里。
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request

from camty.adapters.base import RunContext, ToolAdapter, ToolResult

DEFAULT_BRIDGE = "http://127.0.0.1:8777"


class CollaboratorAdapter(ToolAdapter):
    name = "collaborator"
    description = (
        "Burp Collaborator OOB 工具：action=new 生成载荷域名（返回 payload 与 payload_id），"
        "action=poll 轮询 DNS/HTTP 交互（可用 payload_id 过滤、wait_seconds 等待）。"
        "适用于盲注 OOB 外带（如 Oracle XXE/UTL_HTTP 把数据拼进 Collaborator 子域名）。"
    )
    requires_confirm = False
    requires_finding = False

    def available(self) -> bool:
        return True

    def tool_schema(self) -> dict:
        return {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["new", "poll"],
                    "description": "new=生成新载荷；poll=拉取交互",
                },
                "payload_id": {
                    "type": "string",
                    "description": "poll 时过滤包含该 id 的交互（用 new 返回的 id）",
                },
                "wait_seconds": {
                    "type": "number",
                    "description": "poll 等待交互出现的最长秒数（0=立即返回，上限 120），默认 0",
                },
            },
            "required": ["action"],
        }

    def _bridge(self) -> str:
        return (os.environ.get("CAMTY_COLLAB_BRIDGE") or DEFAULT_BRIDGE).rstrip("/")

    def _get(self, path: str, timeout: float = 15.0) -> dict:
        req = urllib.request.Request(
            self._bridge() + path,
            headers={"Accept": "application/json", "User-Agent": "camty-collaborator"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))

    def run(self, args: dict, ctx: RunContext) -> ToolResult:
        action = str(args.get("action", "new")).strip().lower()
        if action == "new":
            return self._run_new(ctx)
        if action == "poll":
            return self._run_poll(ctx, args)
        return ToolResult(
            summary=f"collaborator 参数错误: 未知 action={action!r}",
            data={"error": f"未知 action={action!r}（支持 new/poll）"},
        )

    def _run_new(self, ctx: RunContext) -> ToolResult:
        try:
            data = self._get("/new")
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            ctx.audit.record(self.name, {"action": "new"}, ok=False, note=str(exc))
            return ToolResult(
                summary=(
                    f"collaborator 不可用: 无法连接本地 Burp 桥接（{self._bridge()}）：{exc}。"
                    "确认 Burp 已启动且 CollaboratorBridge 扩展已加载。"
                ),
                data={"error": str(exc)},
            )
        payload = str(data.get("payload", ""))
        payload_id = str(data.get("id", ""))
        server = str(data.get("server", ""))
        ctx.audit.record(self.name, {"action": "new"}, ok=True, note=payload)
        evidence = ctx.save_evidence(self.name, json.dumps(data, ensure_ascii=False, indent=2))
        return ToolResult(
            summary=(
                f"Collaborator 载荷已生成: {payload}（id={payload_id}，server={server}）。"
                "把该域名拼进 OOB 注入语句后，调用 collaborator action=poll payload_id="
                f"{payload_id} 取回交互。"
            ),
            data={
                "payload": payload,
                "payload_id": payload_id,
                "server": server,
            },
            evidence=evidence,
        )

    def _run_poll(self, ctx: RunContext, args: dict) -> ToolResult:
        payload_id = str(args.get("payload_id") or args.get("id") or "").strip()
        try:
            wait = float(args.get("wait_seconds", 0) or 0)
        except (TypeError, ValueError):
            wait = 0.0
        wait = max(0.0, min(wait, 120.0))
        deadline = time.time() + wait
        last_error = ""
        interactions: list[dict] = []
        while True:
            try:
                data = self._get("/interactions")
                raw = data.get("interactions") or []
                if payload_id:
                    interactions = [
                        it for it in raw
                        if payload_id in str(it.get("id", ""))
                    ]
                else:
                    interactions = list(raw)
                last_error = ""
            except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
                last_error = str(exc)
                interactions = []
            if interactions or time.time() >= deadline:
                break
            time.sleep(2.0)
        if last_error:
            ctx.audit.record(
                self.name, {"action": "poll", "payload_id": payload_id},
                ok=False, note=last_error,
            )
            return ToolResult(
                summary=(
                    f"collaborator 轮询失败: 无法连接本地 Burp 桥接（{self._bridge()}）：{last_error}"
                ),
                data={"error": last_error, "interactions": []},
            )
        ctx.audit.record(
            self.name, {"action": "poll", "payload_id": payload_id},
            ok=True, note=f"{len(interactions)} interactions",
        )
        evidence = ctx.save_evidence(
            self.name, json.dumps(interactions, ensure_ascii=False, indent=2))
        if not interactions:
            return ToolResult(
                summary=(
                    f"Collaborator 暂无交互（payload_id={payload_id or '全部'}，"
                    f"已等待 {wait:g}s）。检查注入语句是否触发回连。"
                ),
                data={"interactions": [], "payload_id": payload_id},
                evidence=evidence,
            )
        brief = []
        findings = []
        for it in interactions:
            it_id = str(it.get("id", ""))
            it_type = str(it.get("type", ""))
            brief.append(f"{it_type} {it_id}")
            findings.append({
                "template": f"oob/collaborator-{it_type.lower()}",
                "severity": "high",
                "url": f"http://{it_id}",
                "detail": f"collaborator interaction id={it_id} type={it_type} "
                          f"client={it.get('client_ip', '')}",
                "verified": True,
            })
        return ToolResult(
            summary=(
                f"Collaborator 收到 {len(interactions)} 条交互: " + "; ".join(brief[:10])
            ),
            data={
                "interactions": interactions,
                "payload_id": payload_id,
                "findings": findings,
            },
            evidence=evidence,
        )
