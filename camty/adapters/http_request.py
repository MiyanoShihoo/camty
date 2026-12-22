"""任意 HTTP 请求适配器：自定义方法/请求头/请求体，完整响应落证据。"""

from __future__ import annotations

import http.client
import json
import math
import re
import urllib.error
import urllib.parse
import urllib.request

from camty.adapters.base import RunContext, ToolAdapter, ToolResult
from camty.modules import http_fp

METHOD_RE = re.compile(r"^[A-Za-z]+$")
HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
ALLOWED_SCHEMES = ("http", "https")
MAX_TIMEOUT = 300.0
MAX_BODY_CHARS = 200000
MAX_BODY_BYTES = 2 * 1024 * 1024
MAX_RESPONSE_BYTES = 5 * 1024 * 1024


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


class HttpRequestAdapter(ToolAdapter):
    name = "http-request"
    description = (
        "发送任意 HTTP 请求（自定义方法、请求头、请求体与超时），返回状态码与响应正文，"
        "完整响应写入证据文件供后续读取。"
    )

    def available(self) -> bool:
        return True

    def tool_schema(self) -> dict:
        return {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "目标 URL"},
                "method": {"type": "string", "default": "GET", "description": "HTTP 方法"},
                "headers": {
                    "type": "object",
                    "description": "可选额外请求头",
                    "additionalProperties": {"type": "string"},
                },
                "body": {
                    "type": "string",
                    "description": "可选请求体；传对象/数组时按 JSON 序列化并自动补 Content-Type",
                },
                "timeout": {
                    "type": "number",
                    "default": 20,
                    "minimum": 0,
                    "maximum": MAX_TIMEOUT,
                    "description": "超时秒数（0 < timeout <= 300）",
                },
                "max_body": {
                    "type": "integer",
                    "default": 20000,
                    "minimum": 0,
                    "maximum": MAX_BODY_CHARS,
                    "description": "返回正文最大字符数",
                },
            },
            "required": ["url"],
        }

    @staticmethod
    def _error(ctx: RunContext, args: dict, note: str) -> ToolResult:
        ctx.audit.record("http-request", args, ok=False, note=note)
        return ToolResult(summary=note, data={"error": note})

    def _urllib_request(self, url: str, method: str, headers: dict,
                        body_bytes: bytes | None, timeout: float):
        """urllib 回退路径。返回 (body_text, status, resp_headers, truncated)。"""
        try:
            req = urllib.request.Request(url, data=body_bytes, headers=headers,
                                         method=method)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read(MAX_RESPONSE_BYTES + 1)
                status = resp.status
                resp_headers = dict(resp.headers.items()) if resp.headers else {}
        except urllib.error.HTTPError as exc:
            raw = exc.read(MAX_RESPONSE_BYTES + 1)
            status = exc.code
            resp_headers = dict(exc.headers.items()) if exc.headers else {}
        truncated = len(raw) > MAX_RESPONSE_BYTES
        if truncated:
            raw = raw[:MAX_RESPONSE_BYTES]
        text = raw.decode("utf-8", errors="replace")
        return text, int(status), resp_headers, truncated

    def run(self, args: dict, ctx: RunContext) -> ToolResult:
        url = str(args.get("url", "") or "").strip()
        if not url:
            return self._error(ctx, {"url": url}, "url 为空")
        method = str(args.get("method") or "GET").strip().upper()
        if not METHOD_RE.match(method):
            return self._error(ctx, {"url": url, "method": method},
                               f"非法 HTTP 方法: {method}")

        raw_headers = args.get("headers") or {}
        if not isinstance(raw_headers, dict):
            return self._error(ctx, {"url": url, "method": method}, "headers 必须是对象")
        headers: dict[str, str] = {}
        for key, value in raw_headers.items():
            name, val = str(key), str(value)
            if not HEADER_NAME_RE.match(name) or _has_control_chars(val):
                return self._error(ctx, {"url": url, "method": method},
                                   f"非法请求头: {name}")
            headers[name] = val

        body = args.get("body")
        body_text: str | None
        if body is None:
            body_text = None
        elif isinstance(body, (dict, list)):
            try:
                body_text = json.dumps(body, ensure_ascii=False)
            except (TypeError, ValueError) as exc:
                return self._error(ctx, {"url": url, "method": method},
                                   f"请求体 JSON 序列化失败: {exc}")
            if not any(key.lower() == "content-type" for key in headers):
                headers["Content-Type"] = "application/json"
        else:
            body_text = str(body)
        body_bytes = None if body_text is None else body_text.encode("utf-8")
        if body_bytes is not None and len(body_bytes) > MAX_BODY_BYTES:
            return self._error(
                ctx, {"url": url, "method": method},
                f"请求体过大: {len(body_bytes)} 字节（上限 {MAX_BODY_BYTES}）")

        try:
            timeout = float(args.get("timeout", 20))
            max_body = int(args.get("max_body", 20000))
        except (TypeError, ValueError):
            return self._error(ctx, {"url": url, "method": method}, "timeout/max_body 非法")
        if not math.isfinite(timeout) or timeout <= 0 or timeout > MAX_TIMEOUT:
            return self._error(
                ctx, {"url": url, "method": method},
                f"timeout 必须在 (0, {MAX_TIMEOUT:g}] 秒内: {args.get('timeout')!r}")
        max_body = max(0, min(max_body, MAX_BODY_CHARS))

        try:
            parsed_url = urllib.parse.urlsplit(url)
            scheme = parsed_url.scheme.lower()
            hostname = parsed_url.hostname
        except ValueError as exc:
            return self._error(ctx, {"url": url, "method": method}, f"url 非法: {exc}")
        if scheme not in ALLOWED_SCHEMES:
            return self._error(
                ctx, {"url": url, "method": method},
                f"不支持的 URL scheme: {scheme or '(空)'}，仅允许 http/https")
        if not hostname:
            return self._error(ctx, {"url": url, "method": method}, "url 缺少主机名")

        ctx.scope.require(url)

        status: int | None = None
        full_body = ""
        resp_headers: dict | None = None
        resp_truncated = False
        try:
            fetched = http_fp.fetch(url, method=method, headers=headers,
                                    body=body_bytes, timeout=timeout)
        except Exception:  # noqa: BLE001 - 指纹层故障回退 urllib
            fetched = None
        if fetched is not None:
            text, status = fetched
            full_body = text.decode("utf-8", errors="replace") if isinstance(text, bytes) else str(text)
            status = int(status) if status is not None else 0
        else:
            try:
                full_body, status, resp_headers, resp_truncated = self._urllib_request(
                    url, method, headers, body_bytes, timeout)
            except (urllib.error.URLError, TimeoutError, OSError, ValueError,
                    http.client.HTTPException) as exc:
                ctx.audit.record("http-request", {"url": url, "method": method},
                                 ok=False, note=f"请求失败: {exc}")
                return ToolResult(
                    summary=f"请求失败: {exc}",
                    data={"url": url, "method": method, "error": str(exc)},
                )

        truncated = len(full_body) > max_body
        body_out = full_body[:max_body] if truncated else full_body

        ev_lines = [f"{method} {url}", f"status: {status}"]
        if resp_headers:
            for key, value in resp_headers.items():
                ev_lines.append(f"{key}: {value}")
        if resp_truncated:
            ev_lines.append(
                f"note: 响应超过 {MAX_RESPONSE_BYTES} 字节读取上限，已截断")
        ev_lines.append("")
        ev_lines.append(full_body)
        evidence = ctx.save_evidence("http-request", "\n".join(ev_lines))

        ctx.audit.record(
            "http-request",
            {"url": url, "method": method, "status": status},
            ok=True,
            note=f"{status} {len(full_body)} chars",
        )
        data = {
            "url": url,
            "method": method,
            "status": status,
            "body": body_out,
            "body_truncated": truncated,
        }
        if resp_headers is not None:
            data["headers"] = resp_headers
        if resp_truncated:
            data["response_truncated"] = True
        return ToolResult(
            summary=f"{method} {url} -> {status} ({len(body_out)} chars)",
            data=data,
            evidence=evidence,
        )
