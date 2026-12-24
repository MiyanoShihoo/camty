"""原始 HTTP 适配器：在一条 TCP/TLS 连接上按顺序发送原始请求字节并收集响应。

面向 HTTP request smuggling / desync 实验：
- 请求可以是原始字符串（自动把换行规整为 CRLF），也可以是结构化对象
  {method, path, headers, body}；headers 用列表可保留重复头（如两个
  Transfer-Encoding）与顺序，也接受普通对象。
- 同一连接内顺序发送多个请求（对应 Burp Repeater 的 "send twice" / group
  in sequence single connection）。
- 支持 pause：发送到 marker（默认空行 \r\n\r\n）后等待 pause_ms 再发剩余字节，
  用于 pause-based CL.0（如等待 61s）。
"""

from __future__ import annotations

import json
import socket
import ssl
import time
import urllib.parse

from camty.adapters.base import RunContext, ToolAdapter, ToolResult

MAX_REQUESTS = 20
MAX_REQ_BYTES = 512 * 1024
MAX_RESP_CHARS = 40000
MAX_PAUSE_MS = 120000


def _to_crlf(text: str) -> str:
    s = str(text)
    s = s.replace("\\r\\n", "\n").replace("\\r", "\n").replace("\\n", "\n")
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    return s.replace("\n", "\r\n")


def _build_raw(item, host: str, port: int, tls: bool) -> bytes:
    if isinstance(item, str):
        return _to_crlf(item).encode("utf-8", "replace")
    if not isinstance(item, dict):
        raise ValueError(f"requests 元素必须是字符串或对象: {type(item).__name__}")
    if item.get("raw") is not None:
        return _to_crlf(str(item["raw"])).encode("utf-8", "replace")
    method = str(item.get("method") or "GET").strip().upper() or "GET"
    path = str(item.get("path") or "/")
    headers = item.get("headers") or []
    pairs: list[tuple[str, str]] = []
    if isinstance(headers, dict):
        pairs = [(str(k), str(v)) for k, v in headers.items()]
    elif isinstance(headers, list):
        for h in headers:
            if isinstance(h, (list, tuple)) and len(h) == 2:
                pairs.append((str(h[0]), str(h[1])))
            elif isinstance(h, dict):
                pairs.append((str(h.get("name")), str(h.get("value"))))
            elif isinstance(h, str) and ":" in h:
                k, v = h.split(":", 1)
                pairs.append((k.strip(), v.strip()))
    body = item.get("body")
    if body is None:
        body_text = ""
    elif isinstance(body, (dict, list)):
        body_text = json.dumps(body, ensure_ascii=False)
    else:
        body_text = _to_crlf(str(body))
    body_bytes = body_text.encode("utf-8", "replace")
    if len(body_bytes) > MAX_REQ_BYTES:
        raise ValueError(f"请求体过大: {len(body_bytes)} 字节")
    lines = [f"{method} {path} HTTP/1.1"]
    has_host = any(k.strip().lower() == "host" for k, _ in pairs)
    if not has_host:
        hostv = host if port in (80, 443) else f"{host}:{port}"
        lines.append(f"Host: {hostv}")
    has_len = any(k.strip().lower() in ("content-length", "transfer-encoding") for k, _ in pairs)
    for k, v in pairs:
        lines.append(f"{k.strip()}: {v.strip()}")
    if body_bytes and not has_len:
        lines.append(f"Content-Length: {len(body_bytes)}")
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8", "replace")
    return head + body_bytes


def _read_response(sock: socket.socket, timeout: float) -> bytes:
    """读一个响应：按 Content-Length / chunked / 连接关闭 / 超时收敛。"""
    buf = b""
    deadline = time.time() + timeout
    head_end = None
    cl: int | None = None
    chunked = False
    while True:
        if head_end is None:
            p = buf.find(b"\r\n\r\n")
            if p >= 0:
                head_end = p + 4
                head = buf[:p].decode("latin1", "replace")
                lines = head.split("\r\n")
                for line in lines[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        kl, vv = k.strip().lower(), v.strip()
                        if kl == "content-length":
                            try:
                                cl = int(vv)
                            except ValueError:
                                cl = None
                        elif kl == "transfer-encoding" and "chunked" in vv.lower():
                            chunked = True
                parts = lines[0].split()
                if len(parts) >= 2 and (parts[1].startswith("1") or parts[1] in ("204", "304")):
                    cl = 0
        if head_end is not None:
            body = buf[head_end:]
            if cl is not None and len(body) >= cl:
                return buf[:head_end + cl]
            if chunked and (b"\r\n0\r\n\r\n" in body or body.endswith(b"0\r\n\r\n")):
                return buf
        rem = deadline - time.time()
        if rem <= 0:
            break
        sock.settimeout(min(rem, 2.0))
        try:
            data = sock.recv(8192)
        except socket.timeout:
            if head_end is not None:
                break
            continue
        except Exception:  # noqa: BLE001
            break
        if not data:
            break
        buf += data
        if len(buf) > 2_000_000:
            break
    return buf


class RawHttpAdapter(ToolAdapter):
    name = "raw-http"
    description = (
        "原始 HTTP 连接适配器：对同一 TCP/TLS 连接按顺序发送原始请求字节并读回响应。"
        "支持原始请求字符串（自动 CRLF 规整）、结构化请求（headers 列表可保留重复头/顺序）、"
        "同一连接多请求顺序发送，以及请求头部后 pause 若干毫秒（pause-based desync）。"
        "用于 HTTP request smuggling / desync 等需要精确控制原始字节的场景。"
    )
    requires_confirm = False

    def available(self) -> bool:
        return True

    def tool_schema(self) -> dict:
        return {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "目标 URL（用于解析 host/port/tls）；也可直接给 host/port"},
                "host": {"type": "string", "description": "目标主机名（与 url 二选一）"},
                "port": {"type": "integer", "description": "端口，默认 443(tls) / 80"},
                "tls": {"type": "boolean", "description": "是否 TLS，默认 true（url 为 https 或 host 未指定 port）"},
                "requests": {
                    "type": "array",
                    "description": "请求列表，按顺序在同一连接上发送。元素可为原始请求字符串（如 'POST / HTTP/1.1\\r\\nHost: ...\\r\\n\\r\\n0\\r\\n...'），"
                                   "或 {method,path,headers,body,pause_ms,pause_marker}。headers 可为对象或 [[name,value],...] 列表（保留重复头与顺序）。",
                    "items": {"oneOf": [{"type": "string"}, {"type": "object"}]},
                },
                "request": {"type": "string", "description": "单个原始请求（requests 的简写）"},
                "read_timeout": {"type": "number", "default": 8,
                                 "description": "每个响应的读取超时秒数（默认 8）"},
                "connect_timeout": {"type": "number", "default": 10,
                                    "description": "连接超时秒数（默认 10）"},
                "pause_ms": {"type": "integer", "default": 0,
                             "description": "所有请求的默认 pause 毫秒数（发到 pause_marker 后等待）"},
                "pause_marker": {"type": "string", "default": "\\r\\n\\r\\n",
                                 "description": "pause 标记（默认头部结束空行）"},
            },
            "required": [],
        }

    def _fail(self, ctx: RunContext, args: dict, note: str) -> ToolResult:
        ctx.audit.record(self.name, {
            "host": str(args.get("host") or args.get("url") or ""),
            "n": len(args.get("requests") or []),
        }, ok=False, note=note)
        return ToolResult(summary=note, data={"error": note})

    def run(self, args: dict, ctx: RunContext) -> ToolResult:
        url = str(args.get("url") or "").strip()
        host = str(args.get("host") or "").strip()
        tls = args.get("tls")
        port = args.get("port")
        if url:
            try:
                parts = urllib.parse.urlsplit(url)
            except ValueError as exc:
                return self._fail(ctx, args, f"url 非法: {exc}")
            host = host or (parts.hostname or "")
            scheme = (parts.scheme or "").lower()
            if tls is None:
                tls = scheme != "http"
            if port is None and parts.port:
                port = parts.port
            if tls:
                ctx.scope.require(url if parts.scheme else f"https://{host}/")
        else:
            if not host:
                return self._fail(ctx, args, "需要 url 或 host")
            if tls is None:
                tls = True
            ctx.scope.require(f"{'https' if tls else 'http'}://{host}/")
        port = int(port if port is not None else (443 if tls else 80))
        tls = bool(tls)

        reqs = args.get("requests")
        if reqs is None and args.get("request") is not None:
            reqs = [args["request"]]
        if not isinstance(reqs, list) or not reqs:
            return self._fail(ctx, args, "requests 必须是非空数组（或给 request）")
        if len(reqs) > MAX_REQUESTS:
            return self._fail(ctx, args, f"requests 数量超上限 {MAX_REQUESTS}")

        try:
            read_timeout = float(args.get("read_timeout", 8))
            connect_timeout = float(args.get("connect_timeout", 10))
            default_pause_ms = int(args.get("pause_ms") or 0)
            default_marker = str(args.get("pause_marker") or "\r\n\r\n")
        except (TypeError, ValueError):
            return self._fail(ctx, args, "read_timeout/connect_timeout/pause_ms 非法")

        built: list[dict] = []
        try:
            for item in reqs:
                raw = _build_raw(item, host, port, tls)
                if len(raw) > MAX_REQ_BYTES:
                    raise ValueError(f"请求过大: {len(raw)} 字节")
                pause_ms = default_pause_ms
                marker = default_marker
                if isinstance(item, dict):
                    if item.get("pause_ms") is not None:
                        pause_ms = int(item.get("pause_ms") or 0)
                    if item.get("pause_marker") is not None:
                        marker = str(item.get("pause_marker"))
                pause_ms = max(0, min(pause_ms, MAX_PAUSE_MS))
                built.append({"raw": raw, "pause_ms": pause_ms, "marker": marker})
        except (ValueError, TypeError) as exc:
            return self._fail(ctx, args, f"请求构造失败: {exc}")

        sock = None
        responses: list[str] = []
        errors: list[str] = []
        try:
            sock = socket.create_connection((host, port), timeout=connect_timeout)
            if tls:
                ctx_ssl = ssl.create_default_context()
                ctx_ssl.check_hostname = False
                ctx_ssl.verify_mode = ssl.CERT_NONE
                sock = ctx_ssl.wrap_socket(sock, server_hostname=host)
            for idx, req in enumerate(built, 1):
                raw = req["raw"]
                pause_ms = req["pause_ms"]
                if pause_ms > 0:
                    marker = req["marker"].replace("\\r\\n", "\r\n").encode("utf-8", "replace")
                    pos = raw.find(marker)
                    if pos >= 0:
                        sock.sendall(raw[:pos + len(marker)])
                        time.sleep(pause_ms / 1000.0)
                        if pos + len(marker) < len(raw):
                            sock.sendall(raw[pos + len(marker):])
                    else:
                        sock.sendall(raw)
                else:
                    sock.sendall(raw)
                resp = _read_response(sock, read_timeout)
                responses.append(resp.decode("utf-8", "replace"))
                if not resp:
                    errors.append(f"request#{idx}: 无响应（连接可能已关闭）")
                    break
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{type(exc).__name__}: {exc}")
        finally:
            try:
                if sock is not None:
                    sock.close()
            except Exception:  # noqa: BLE001
                pass

        out_parts = []
        for i, (req, resp) in enumerate(zip(built, responses), 1):
            out_parts.append(
                f"===== request #{i} =====\n{req['raw'].decode('utf-8', 'replace')}\n"
                f"===== response #{i} =====\n{resp[:MAX_RESP_CHARS]}\n"
            )
        if errors:
            out_parts.append("===== errors =====\n" + "\n".join(errors) + "\n")
        evidence_text = "\n".join(out_parts)
        evidence = ctx.save_evidence("raw-http", evidence_text.replace("\r\n", "\n"))
        ctx.audit.record(self.name, {
            "host": host, "port": port, "tls": tls, "n": len(built),
        }, ok=bool(responses), note=f"n={len(built)} resp={len(responses)} chars={sum(len(r) for r in responses)} "
                                    f"{('err=' + errors[0][:80]) if errors else ''}".strip())
        return ToolResult(
            summary=f"{host}:{port} 原始 HTTP 发送 {len(built)} 条 → 收到 {len(responses)} 个响应"
                    f"（{sum(len(r) for r in responses)} chars）",
            data={
                "host": host, "port": port, "tls": tls,
                "n_requests": len(built),
                "n_responses": len(responses),
                "responses": [r[:MAX_RESP_CHARS] for r in responses],
                "errors": errors,
                "evidence_path": evidence,
            },
            evidence=evidence,
        )


__all__ = ["RawHttpAdapter"]
