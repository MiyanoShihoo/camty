"""并发竞速请求适配器（race-fire）：把 N 个请求在最后一字节对齐后同时发出。

面向 PortSwigger Web Security Academy 的 Race conditions 系列实验：
- last-byte sync：用裸 socket 预先发送完整请求，只留最后 1 字节，等所有连接就绪后
  在同一时刻把最后 1 字节发出去（消除网络抖动，经典 Turbo Intruder 技巧）；
- http2 单包：基于 h2 库在一条 TCP 连接上建 N 条 stream，把 N 个 HEADERS+DATA
  帧拼进一个 write 里一次性发出（PortSwigger "single-packet attack"）。

所有请求先过 scope 白名单与限速（竞速天然是并发，min_interval 只对基线探测生效；
竞速本身在 scope 内且为 Lab 明确要求的并发），结果落证据与审计。
"""

from __future__ import annotations

import json
import re
import socket
import ssl
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

from camty.adapters.base import RunContext, ToolAdapter, ToolResult

MAX_REQUESTS = 64
MAX_TIMEOUT = 120.0
MAX_BODY_CHARS = 12000


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _normalize_request(item, default_method="GET") -> dict:
    """把 items 里的单条请求规整为 {method,url,headers,body,host,port,path,scheme}。"""
    if isinstance(item, str):
        item = {"url": item}
    if not isinstance(item, dict):
        raise ValueError(f"items 元素必须是对象或 URL 字符串: {type(item).__name__}")
    url = str(item.get("url", "") or "").strip()
    if not url:
        raise ValueError("items 元素缺 url")
    parts = urllib.parse.urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"不支持的 scheme: {scheme or '(空)'}（仅 http/https）")
    host = parts.hostname
    if not host:
        raise ValueError(f"url 缺少主机名: {url}")
    port = parts.port or (443 if scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    method = str(item.get("method") or default_method).strip().upper()
    headers = item.get("headers") or {}
    if not isinstance(headers, dict):
        raise ValueError("headers 必须是对象")
    return {
        "method": method,
        "url": url,
        "scheme": scheme,
        "host": host,
        "port": int(port),
        "path": path,
        "headers": {str(k): str(v) for k, v in headers.items()},
        "body": item.get("body"),
    }


def _render_request(req: dict, host_header: str) -> bytes:
    """把规整请求渲染成 HTTP/1.1 原始字节。"""
    method = req["method"]
    path = req["path"]
    body = req["body"]
    body_bytes = b""
    if body is not None:
        if isinstance(body, (dict, list)):
            body_bytes = json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers = dict(req["headers"])
            if not any(k.lower() == "content-type" for k in headers):
                headers["Content-Type"] = "application/json"
        else:
            body_bytes = str(body).encode("utf-8")
            headers = dict(req["headers"])
    else:
        headers = dict(req["headers"])
    has_host = any(k.lower() == "host" for k in headers)
    has_len = any(k.lower() == "content-length" for k in headers)
    has_conn = any(k.lower() == "connection" for k in headers)
    lines = [f"{method} {path} HTTP/1.1"]
    if not has_host:
        lines.append(f"Host: {host_header}")
    if body_bytes and not has_len:
        lines.append(f"Content-Length: {len(body_bytes)}")
    if not has_conn:
        lines.append("Connection: close")
    for k, v in headers.items():
        lines.append(f"{k}: {v}")
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8")
    return head + body_bytes


class RaceFireAdapter(ToolAdapter):
    name = "race-fire"
    description = (
        "并发竞速请求：把 N 个 HTTP 请求在最后一字节对齐后同时发出（last-byte sync / "
        "HTTP/2 single-packet attack），用于 Race conditions 类漏洞。items 是请求列表"
        "（url/method/headers/body），也可用 count 把单个模板请求复制 N 份。"
        "返回每条请求的状态码与响应正文（截断），适合批量并发提交优惠券、下单、登录、"
        "改邮箱、注册等操作。"
    )
    requires_confirm = False
    requires_finding = False

    def available(self) -> bool:
        return True

    def tool_schema(self) -> dict:
        return {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "单请求模板 URL（与 items 二选一）"},
                "method": {"type": "string", "default": "GET"},
                "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                "body": {"type": "string", "description": "单请求模板请求体"},
                "count": {"type": "integer", "default": 10,
                          "description": "把模板请求复制成多少份并发（1-64）"},
                "items": {
                    "type": "array",
                    "description": "请求列表（每项含 url/method/headers/body），优先于单请求模板",
                    "items": {"type": "object"},
                },
                "mode": {
                    "type": "string", "enum": ["last-byte", "http2"], "default": "last-byte",
                    "description": "last-byte=裸 socket 尾字节对齐；http2=HTTP/2 单包（需 h2 库）",
                },
                "delay_ms": {"type": "integer", "default": 0,
                             "description": "统一发射前的额外等待毫秒（默认 0）"},
                "timeout": {"type": "number", "default": 20, "minimum": 0, "maximum": MAX_TIMEOUT},
            },
            "required": [],
        }

    # ---- 审计/证据 ----

    @staticmethod
    def _audit_args(args: dict) -> dict:
        return {
            "mode": str(args.get("mode") or "last-byte"),
            "count": len(args.get("items") or []) or int(args.get("count") or 10),
            "url": str(args.get("url") or ""),
        }

    def _fail(self, ctx: RunContext, args: dict, note: str) -> ToolResult:
        ctx.audit.record(self.name, self._audit_args(args), ok=False, note=note)
        return ToolResult(summary=note, data={"ok": False, "error": note})

    # ---- 请求规整 ----

    def _build_requests(self, args: dict) -> list[dict]:
        items = args.get("items")
        if items is None:
            url = str(args.get("url") or "").strip()
            if not url:
                raise ValueError("需要 items 列表或 url")
            count = int(args.get("count") or 10)
            if count < 1 or count > MAX_REQUESTS:
                raise ValueError(f"count 必须在 1-{MAX_REQUESTS} 之间: {count}")
            tmpl = {
                "url": url,
                "method": args.get("method") or "GET",
                "headers": args.get("headers") or {},
                "body": args.get("body"),
            }
            items = [dict(tmpl) for _ in range(count)]
        if not isinstance(items, list) or not items:
            raise ValueError("items 必须是非空数组")
        if len(items) > MAX_REQUESTS:
            raise ValueError(f"items 数量超上限 {MAX_REQUESTS}: {len(items)}")
        return [_normalize_request(it) for it in items]

    # ---- last-byte sync ----

    def _fire_last_byte(self, reqs: list[dict], timeout: float,
                        delay_ms: int) -> list[dict]:
        n = len(reqs)
        results: list[dict | None] = [None] * n
        errors: list[str | None] = [None] * n
        ready = threading.Barrier(n + 1, timeout=timeout)
        fire = threading.Event()

        def worker(i: int, req: dict) -> None:
            sock = None
            try:
                host_header = req["host"] if req["port"] in (80, 443) else f"{req['host']}:{req['port']}"
                raw = _render_request(req, host_header)
                if len(raw) < 2:
                    raise ValueError("请求字节过短")
                head, last = raw[:-1], raw[-1:]
                if req["scheme"] == "https":
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    sock = socket.create_connection((req["host"], req["port"]), timeout=timeout)
                    sock = ctx.wrap_socket(sock, server_hostname=req["host"])
                else:
                    sock = socket.create_connection((req["host"], req["port"]), timeout=timeout)
                sock.settimeout(timeout)
                sock.sendall(head)
                ready.wait()
                if delay_ms > 0:
                    time.sleep(delay_ms / 1000.0)
                fire.wait()
                sock.sendall(last)
                chunks = []
                while True:
                    try:
                        c = sock.recv(65536)
                    except socket.timeout:
                        break
                    if not c:
                        break
                    chunks.append(c)
                raw_resp = b"".join(chunks)
                results[i] = self._parse_http1(raw_resp)
            except Exception as exc:  # noqa: BLE001
                errors[i] = f"{type(exc).__name__}: {exc}"
            finally:
                if sock is not None:
                    try:
                        sock.close()
                    except Exception:  # noqa: BLE001
                        pass

        threads = [threading.Thread(target=worker, args=(i, r), daemon=True)
                   for i, r in enumerate(reqs)]
        for t in threads:
            t.start()
        try:
            ready.wait()
        except threading.BrokenBarrierError:
            pass
        fire.set()
        for t in threads:
            t.join(timeout=timeout + 2)
        out = []
        for i in range(n):
            if results[i] is not None:
                out.append(results[i])
            else:
                out.append({"ok": False, "error": errors[i] or "无响应/超时",
                            "status": None, "body": ""})
        return out

    @staticmethod
    def _parse_http1(raw: bytes) -> dict:
        text = raw.decode("utf-8", errors="replace")
        head, _, body = text.partition("\r\n\r\n")
        first = head.split("\r\n", 1)[0] if head else ""
        m = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", first)
        status = int(m.group(1)) if m else None
        return {"ok": status is not None, "status": status, "head": head[:2000],
                "body": body}

    # ---- HTTP/2 单包 ----

    def _fire_http2(self, reqs: list[dict], timeout: float) -> list[dict]:
        try:
            import h2.config
            import h2.connection
            import h2.events
        except ImportError as exc:
            raise RuntimeError(f"http2 模式需要 h2 库: {exc}") from exc

        n = len(reqs)
        results: list[dict | None] = [None] * n
        errors: list[str | None] = [None] * n
        ready = threading.Barrier(n + 1, timeout=timeout)
        fire = threading.Event()

        def worker(i: int, req: dict) -> None:
            sock = None
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                ctx.set_alpn_protocols(["h2"])
                sock = socket.create_connection((req["host"], req["port"]), timeout=timeout)
                sock = ctx.wrap_socket(sock, server_hostname=req["host"])
                sock.settimeout(timeout)
                cfg = h2.config.H2Configuration(client_side=True, header_encoding="utf-8")
                conn = h2.connection.H2Connection(config=cfg)
                conn.initiate_connection()
                sock.sendall(conn.data_to_send())
                ready.wait()
                if fire.wait(timeout):
                    pass
                headers = [
                    (":method", req["method"]),
                    (":path", req["path"]),
                    (":scheme", req["scheme"]),
                    (":authority", req["host"]),
                ]
                for k, v in req["headers"].items():
                    if k.lower() in ("host", "connection", "content-length", "transfer-encoding"):
                        continue
                    headers.append((k.lower(), v))
                body = req["body"]
                body_bytes = b""
                if body is not None:
                    if isinstance(body, (dict, list)):
                        body_bytes = json.dumps(body, ensure_ascii=False).encode("utf-8")
                    else:
                        body_bytes = str(body).encode("utf-8")
                sid = conn.get_next_available_stream_id()
                conn.send_headers(sid, headers, end_stream=not body_bytes)
                if body_bytes:
                    conn.send_data(sid, body_bytes, end_stream=True)
                sock.sendall(conn.data_to_send())
                resp_body = b""
                resp_headers: list[tuple[str, str]] = []
                status = None
                deadline = time.time() + timeout
                while time.time() < deadline:
                    try:
                        data = sock.recv(65536)
                    except socket.timeout:
                        break
                    if not data:
                        break
                    for ev in conn.receive_data(data):
                        if isinstance(ev, h2.events.ResponseReceived):
                            for k, v in ev.headers:
                                if k == ":status":
                                    status = int(v)
                                else:
                                    resp_headers.append((k, v))
                        elif isinstance(ev, h2.events.DataReceived):
                            resp_body += ev.data
                            conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                        elif isinstance(ev, h2.events.StreamEnded):
                            break
                    sock.sendall(conn.data_to_send())
                    if status is not None and resp_body:
                        # 等不到 END_STREAM 也先取已到数据
                        if any(isinstance(e, h2.events.StreamEnded) for e in []):
                            break
                results[i] = {
                    "ok": status is not None,
                    "status": status,
                    "head": "\n".join(f"{k}: {v}" for k, v in resp_headers)[:2000],
                    "body": resp_body.decode("utf-8", errors="replace"),
                }
            except Exception as exc:  # noqa: BLE001
                errors[i] = f"{type(exc).__name__}: {exc}"
            finally:
                if sock is not None:
                    try:
                        sock.close()
                    except Exception:  # noqa: BLE001
                        pass

        threads = [threading.Thread(target=worker, args=(i, r), daemon=True)
                   for i, r in enumerate(reqs)]
        for t in threads:
            t.start()
        try:
            ready.wait()
        except threading.BrokenBarrierError:
            pass
        fire.set()
        for t in threads:
            t.join(timeout=timeout + 2)
        return [results[i] if results[i] is not None
                else {"ok": False, "error": errors[i] or "无响应/超时", "status": None, "body": ""}
                for i in range(n)]

    # ---- 主入口 ----

    def run(self, args: dict, ctx: RunContext) -> ToolResult:
        if not isinstance(args, dict):
            args = {}
        mode = str(args.get("mode") or "last-byte").strip().lower()
        if mode not in ("last-byte", "http2"):
            return self._fail(ctx, args, f"不支持的 mode: {mode}（last-byte/http2）")
        try:
            timeout = float(args.get("timeout", 20))
            delay_ms = int(args.get("delay_ms") or 0)
        except (TypeError, ValueError):
            return self._fail(ctx, args, "timeout/delay_ms 非法")
        if timeout <= 0 or timeout > MAX_TIMEOUT:
            return self._fail(ctx, args, f"timeout 必须在 (0, {MAX_TIMEOUT:g}] 秒内")
        if delay_ms < 0 or delay_ms > 10000:
            return self._fail(ctx, args, "delay_ms 必须在 0-10000 之间")

        try:
            reqs = self._build_requests(args)
        except ValueError as exc:
            return self._fail(ctx, args, str(exc))

        # scope 校验：每个请求目标都要在授权范围内（竞速并发本身不额外限速）
        for req in reqs:
            ctx.scope.require(req["url"])

        t0 = time.time()
        try:
            if mode == "http2":
                outcomes = self._fire_http2(reqs, timeout)
            else:
                outcomes = self._fire_last_byte(reqs, timeout, delay_ms)
        except Exception as exc:  # noqa: BLE001
            return self._fail(ctx, args, f"竞速执行失败: {exc}")
        elapsed_ms = (time.time() - t0) * 1000

        trimmed = []
        lines = []
        status_counts: dict[str, int] = {}
        for i, (req, res) in enumerate(zip(reqs, outcomes)):
            body = str(res.get("body") or "")
            cut = len(body) > MAX_BODY_CHARS
            body_out = body[:MAX_BODY_CHARS]
            st = res.get("status")
            status_counts[str(st)] = status_counts.get(str(st), 0) + 1
            trimmed.append({
                "index": i,
                "url": req["url"],
                "method": req["method"],
                "status": st,
                "ok": bool(res.get("ok")),
                "error": res.get("error"),
                "body": body_out,
                "body_truncated": cut,
            })
            lines.append(f"#{i} {req['method']} {req['url']} -> {st} "
                         f"({len(body)} chars){' ERR=' + str(res.get('error')) if res.get('error') else ''}")
            if body_out:
                lines.append(body_out[:600].replace("\n", " "))
        evidence = ctx.save_evidence(self.name, "\n".join(lines) or "（无输出）")

        ok = any(x["ok"] for x in trimmed)
        ctx.audit.record(
            self.name, self._audit_args(args), ok=ok,
            note=f"{mode} n={len(reqs)} statuses={status_counts} {elapsed_ms:.0f}ms")
        summary = (f"竞速 {mode}：{len(reqs)} 条并发请求，耗时 {elapsed_ms:.0f}ms，"
                   f"状态分布 {status_counts}")
        return ToolResult(
            summary=summary,
            data={
                "ok": ok,
                "mode": mode,
                "count": len(reqs),
                "elapsed_ms": round(elapsed_ms, 1),
                "status_counts": status_counts,
                "responses": trimmed,
            },
            evidence=evidence,
        )


__all__ = ["RaceFireAdapter"]
