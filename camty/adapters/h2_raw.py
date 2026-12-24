"""原始 HTTP/2 适配器：手工组 HPACK 与帧，支持任意头部值（含 CRLF 注入）。

面向 HTTP/2 request smuggling / desync / request tunnelling 实验：
- 直接使用 hpack 编码头部，绕过 h2 库对 header 值的校验，因此可以发送
  含 \r\n 的 header 值、伪造的 content-length、transfer-encoding 等。
- 对同一 TLS(ALPN h2) 连接按顺序在多个 stream 上发送请求并读回响应：
  HEADERS(END_HEADERS) [+ DATA(END_STREAM)]。
- 支持每个请求前的 delay_ms（如先投毒、等待 5 秒、再发请求取被污染的响应）。
- 响应解析：处理 HEADERS/CONTINUATION/DATA/SETTINGS/PING/RST_STREAM/GOAWAY，
  自动回 WINDOW_UPDATE / SETTINGS ACK / PING ACK。
"""

from __future__ import annotations

import importlib.util
import json
import socket
import ssl
import time
import urllib.parse

from camty.adapters.base import RunContext, ToolAdapter, ToolResult

MAX_REQUESTS = 20
MAX_REQ_BYTES = 512 * 1024
MAX_RESP_CHARS = 40000
MAX_DELAY_MS = 120000


def _norm_val(v: str) -> str:
    # 把字面的 \r\n（双反斜杠）和真实 CR/LF 都规整为单一 CRLF（避免 \r\r\n）
    s = str(v).replace("\\r\\n", "\n").replace("\\r", "\n").replace("\\n", "\n")
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    return s.replace("\n", "\r\n")


def _frame(ftype: int, flags: int, sid: int, payload: bytes = b"") -> bytes:
    return (len(payload).to_bytes(3, "big") + bytes([ftype, flags])
            + (sid & 0x7FFFFFFF).to_bytes(4, "big") + payload)


class _Conn:
    def __init__(self, sock: socket.socket, default_timeout: float):
        import hpack

        self.sock = sock
        self.buf = b""
        self.decoder = hpack.Decoder()
        self.default_timeout = default_timeout

    def recv_some(self, timeout: float) -> bool:
        self.sock.settimeout(max(0.05, timeout))
        try:
            data = self.sock.recv(65536)
        except socket.timeout:
            return False
        except Exception:  # noqa: BLE001
            return False
        if not data:
            return False
        self.buf += data
        return True

    def read_frame(self, deadline: float):
        while len(self.buf) < 9:
            rem = deadline - time.time()
            if rem <= 0:
                return None
            if not self.recv_some(rem):
                if time.time() >= deadline:
                    return None
                # timeout happened early because recv_some used remaining time; treat as deadline
                if time.time() >= deadline:
                    return None
                continue
        length = int.from_bytes(self.buf[:3], "big")
        ftype = self.buf[3]
        flags = self.buf[4]
        sid = int.from_bytes(self.buf[5:9], "big") & 0x7FFFFFFF
        while len(self.buf) < 9 + length:
            rem = deadline - time.time()
            if rem <= 0:
                return None
            if not self.recv_some(rem):
                if time.time() >= deadline:
                    return None
                continue
        payload = self.buf[9:9 + length]
        self.buf = self.buf[9 + length:]
        return ftype, flags, sid, payload

    def send_window_update(self, sid: int, inc: int) -> None:
        if inc <= 0:
            return
        try:
            self.sock.sendall(_frame(0x8, 0, sid, (inc & 0x7FFFFFFF).to_bytes(4, "big")))
        except Exception:  # noqa: BLE001
            pass


def _h2_headers(item: dict, host: str, port: int, tls: bool) -> list[tuple[str, str]]:
    method = str(item.get("method") or "GET").strip().upper() or "GET"
    path = _norm_val(item.get("path") or "/")
    scheme = "https" if tls else "http"
    authority = host if port in (80, 443) else f"{host}:{port}"
    headers = item.get("headers") or []
    pairs: list[tuple[str, str]] = []
    if isinstance(headers, dict):
        pairs = [(str(k), _norm_val(v)) for k, v in headers.items()]
    elif isinstance(headers, list):
        for h in headers:
            if isinstance(h, (list, tuple)) and len(h) == 2:
                pairs.append((str(h[0]), _norm_val(h[1])))
            elif isinstance(h, dict):
                pairs.append((str(h.get("name")), _norm_val(h.get("value"))))
            elif isinstance(h, str) and ":" in h:
                k, v = h.split(":", 1)
                pairs.append((k.strip(), _norm_val(v.strip())))
    has_pseudo = any(k.startswith(":") for k, _ in pairs)
    out: list[tuple[str, str]] = []
    if has_pseudo:
        # 伪头部必须在最前；保持用户给定顺序（可注入 \r\n 到 :path）
        for k, v in pairs:
            if k.startswith(":"):
                out.append((k, v))
    else:
        out = [(":method", method), (":path", path), (":scheme", scheme), (":authority", authority)]
    for k, v in pairs:
        if not k.startswith(":"):
            out.append((k, v))
    return out


class H2RawAdapter(ToolAdapter):
    name = "h2-raw"
    description = (
        "原始 HTTP/2 适配器：手工 HPACK 编码 + 裸帧发送，允许任意头部值（CRLF 注入）、"
        "伪造 Content-Length/Transfer-Encoding，支持同一连接顺序多请求与请求前 delay_ms。"
        "用于 HTTP/2 request smuggling / splitting / request tunnelling / response queue poisoning 实验。"
        "每个 requests 元素：{method,path,headers,body,delay_ms} 或 {headers:[[name,value],...],body}；"
        "headers 中用列表可保留重复头与顺序，值里的 \\r\\n 会变成真实 CRLF。"
    )
    requires_confirm = False

    def available(self) -> bool:
        return importlib.util.find_spec("hpack") is not None

    def tool_schema(self) -> dict:
        return {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "目标 URL（解析 host/port）"},
                "host": {"type": "string"},
                "port": {"type": "integer"},
                "tls": {"type": "boolean", "default": True},
                "requests": {
                    "type": "array",
                    "description": "请求列表（同一连接顺序发送）。元素：{method,path,headers,body,delay_ms}；"
                                   "headers 可为对象或 [[name,value],...] 列表；若要完全控制伪头部（如 :path 注入 CRLF），"
                                   "把 [\":method\",\"GET\"],[\":path\",\"...\"],[\":scheme\",\"https\"],[\":authority\",\"...\"] 也写进 headers 列表。",
                    "items": {"type": "object"},
                },
                "read_timeout": {"type": "number", "default": 8},
                "connect_timeout": {"type": "number", "default": 10},
            },
            "required": ["requests"],
        }

    def _fail(self, ctx: RunContext, args: dict, note: str) -> ToolResult:
        ctx.audit.record(self.name, {"host": str(args.get("host") or args.get("url") or ""),
                                     "n": len(args.get("requests") or [])}, ok=False, note=note)
        return ToolResult(summary=note, data={"error": note})

    def run(self, args: dict, ctx: RunContext) -> ToolResult:
        try:
            import hpack
        except ImportError as exc:
            return self._fail(ctx, args, f"h2-raw 需要 hpack 库: {exc}")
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
            if tls is None:
                tls = (parts.scheme or "").lower() != "http"
            if port is None and parts.port:
                port = parts.port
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
        if not isinstance(reqs, list) or not reqs:
            return self._fail(ctx, args, "requests 必须是非空数组")
        if len(reqs) > MAX_REQUESTS:
            return self._fail(ctx, args, f"requests 数量超上限 {MAX_REQUESTS}")
        try:
            read_timeout = float(args.get("read_timeout", 8))
            connect_timeout = float(args.get("connect_timeout", 10))
        except (TypeError, ValueError):
            return self._fail(ctx, args, "read_timeout/connect_timeout 非法")

        sock = None
        results: list[dict] = []
        req_logs: list[dict] = []
        errors: list[str] = []
        try:
            sock = socket.create_connection((host, port), timeout=connect_timeout)
            if tls:
                ctx_ssl = ssl.create_default_context()
                ctx_ssl.check_hostname = False
                ctx_ssl.verify_mode = ssl.CERT_NONE
                ctx_ssl.set_alpn_protocols(["h2"])
                sock = ctx_ssl.wrap_socket(sock, server_hostname=host)
            conn = _Conn(sock, read_timeout)
            sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + _frame(0x4, 0, 0, b""))
            enc = hpack.Encoder()
            next_sid = 1
            for idx, item in enumerate(reqs, 1):
                if not isinstance(item, dict):
                    raise ValueError(f"requests 元素必须是对象: {type(item).__name__}")
                delay_ms = max(0, min(int(item.get("delay_ms") or 0), MAX_DELAY_MS))
                if delay_ms:
                    time.sleep(delay_ms / 1000.0)
                pairs = _h2_headers(item, host, port, tls)
                body = item.get("body")
                if body is None:
                    body_text = ""
                elif isinstance(body, (dict, list)):
                    body_text = json.dumps(body, ensure_ascii=False)
                else:
                    body_text = _norm_val(str(body))
                body_bytes = body_text.encode("utf-8", "replace")
                if len(body_bytes) > MAX_REQ_BYTES:
                    raise ValueError(f"请求体过大: {len(body_bytes)}")
                req_logs.append({
                    "index": idx,
                    "headers": [[k, v.replace("\r", "\\r").replace("\n", "\\n")] for k, v in pairs],
                    "body": body_text[:1000].replace("\r", "\\r").replace("\n", "\\n"),
                })
                sid = next_sid
                next_sid += 2
                encoded = enc.encode([(k, v) for k, v in pairs])
                # HEADERS 帧：END_HEADERS；无 body 时加 END_STREAM
                flags = 0x4 | (0x1 if not body_bytes else 0)
                sock.sendall(_frame(0x1, flags, sid, encoded))
                if body_bytes:
                    # 简单分片，避免单帧过大；按每片 16000 字节
                    off = 0
                    while off < len(body_bytes):
                        chunk = body_bytes[off:off + 16000]
                        off += len(chunk)
                        last = off >= len(body_bytes)
                        sock.sendall(_frame(0x0, 0x1 if last else 0, sid, chunk))
                # 读取该 stream 的响应
                deadline = time.time() + read_timeout
                status = None
                resp_headers: list[tuple[str, str]] = []
                resp_body = b""
                pending = None
                while time.time() < deadline:
                    fr = conn.read_frame(deadline)
                    if fr is None:
                        break
                    ftype, fflags, fsid, payload = fr
                    if ftype == 0x4:  # SETTINGS
                        if not (fflags & 0x1):
                            try:
                                sock.sendall(_frame(0x4, 0x1, 0, b""))
                            except Exception:  # noqa: BLE001
                                pass
                    elif ftype == 0x6:  # PING
                        if not (fflags & 0x1) and len(payload) == 8:
                            try:
                                sock.sendall(_frame(0x6, 0x1, 0, payload))
                            except Exception:  # noqa: BLE001
                                pass
                    elif ftype == 0x1 or ftype == 0x9:  # HEADERS / CONTINUATION
                        data = payload
                        if ftype == 0x1:
                            if fflags & 0x8 and data:
                                pad = data[0]
                                data = data[1:-pad] if pad else data[1:]
                            if fflags & 0x20:
                                data = data[5:]
                            pending = data
                        else:
                            pending = (pending or b"") + payload
                        if fflags & 0x4:
                            try:
                                decoded = conn.decoder.decode(pending or b"")
                            except Exception:  # noqa: BLE001
                                decoded = []
                            pending = None
                            for k, v in decoded:
                                if fsid == sid:
                                    if k == ":status":
                                        try:
                                            status = int(v)
                                        except ValueError:
                                            pass
                                    elif not k.startswith(":"):
                                        resp_headers.append((k, v))
                        if fsid == sid and (fflags & 0x1):
                            break
                    elif ftype == 0x0:  # DATA
                        data = payload
                        if fflags & 0x8 and data:
                            pad = data[0]
                            data = data[1:-pad] if pad else data[1:]
                        if fsid == sid:
                            resp_body += data
                        if data:
                            conn.send_window_update(0, len(data))
                            conn.send_window_update(fsid, len(data))
                        if fsid == sid and (fflags & 0x1):
                            break
                    elif ftype == 0x3:  # RST_STREAM
                        if fsid == sid:
                            break
                    elif ftype == 0x7:  # GOAWAY
                        break
                results.append({
                    "status": status,
                    "headers": "\n".join(f"{k}: {v}" for k, v in resp_headers)[:3000],
                    "body": resp_body.decode("utf-8", "replace")[:MAX_RESP_CHARS],
                })
                if status is None and not resp_body:
                    errors.append(f"request#{idx}: 未收到响应（stream {sid}）")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{type(exc).__name__}: {exc}")
        finally:
            try:
                if sock is not None:
                    sock.close()
            except Exception:  # noqa: BLE001
                pass

        parts = []
        for i, r in enumerate(results, 1):
            rl = req_logs[i - 1] if i - 1 < len(req_logs) else None
            req_txt = ""
            if rl is not None:
                hdr_lines = "\n".join(f"{k}: {v}" for k, v in rl["headers"])
                req_txt = (f"===== request #{i} =====\nheaders:\n{hdr_lines}\n"
                           f"body: {rl['body']}\n")
            parts.append(req_txt
                         + f"===== response #{i} =====\nstatus: {r['status']}\n{r['headers']}\n\n{r['body']}\n")
        if errors:
            parts.append("===== errors =====\n" + "\n".join(errors) + "\n")
        evidence_text = "\n".join(parts)
        evidence = ctx.save_evidence("h2-raw", evidence_text.replace("\r\n", "\n"))
        statuses = [r["status"] for r in results]
        ctx.audit.record(self.name, {"host": host, "port": port, "n": len(reqs)},
                         ok=bool(results), note=f"n={len(reqs)} resp={len(results)} statuses={statuses}")
        return ToolResult(
            summary=f"{host}:{port} H2 发送 {len(reqs)} 条 → 响应 {len(results)} 个，状态 {statuses}"
                    + (f"，错误: {errors[0][:100]}" if errors else ""),
            data={
                "host": host, "port": port,
                "n_requests": len(reqs),
                "responses": [{"status": r["status"], "headers": r["headers"], "body": r["body"]}
                              for r in results],
                "errors": errors,
                "evidence_path": evidence,
            },
            evidence=evidence,
        )


__all__ = ["H2RawAdapter"]
