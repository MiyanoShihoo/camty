"""LLM 调用录制（ARTEX LLM 录制语义）：记录每次模型调用的请求/响应/耗时/用量。

默认关闭；面板启动时显式启用（recorder.set_enabled(True)），或设置环境变量
CAMTY_LLM_RECORD=1 强制开启。录制写入平台库 llm_records 表（camty.platform），
写入失败静默忽略——录制不能拖垮正常调用。
"""

from __future__ import annotations

import json
import os
import threading
import time

_lock = threading.Lock()
_enabled: bool | None = None


def enabled() -> bool:
    global _enabled
    raw = os.environ.get("CAMTY_LLM_RECORD", "").strip()
    if raw in ("1", "true", "on"):
        return True
    if raw in ("0", "false", "off"):
        return False
    with _lock:
        if _enabled is None:
            _enabled = _read_setting()
        return bool(_enabled)


def _read_setting() -> bool:
    try:
        from camty import platform

        store = platform.existing_store()
        if store is None:
            return False
        try:
            value = store.get_setting("llm_recording", None)
        finally:
            store.close()
        return False if value is None else bool(value)
    except Exception:  # noqa: BLE001 - 读设置失败按关闭处理
        return False


def set_enabled(value: bool) -> None:
    global _enabled
    with _lock:
        _enabled = bool(value)


def _truncate(text: str, limit: int = 20000) -> str:
    return text if len(text) <= limit else text[:limit] + "\n…（已截断）"


def _messages_json(messages: list[dict]) -> str:
    try:
        return _truncate(json.dumps(messages, ensure_ascii=False, default=str))
    except (TypeError, ValueError):
        return _truncate(str(messages))


def _response_json(result: dict) -> str:
    try:
        return _truncate(json.dumps({
            "content": result.get("content", ""),
            "tool_calls": result.get("tool_calls", []),
            "usage": result.get("usage", {}),
        }, ensure_ascii=False, default=str))
    except (TypeError, ValueError):
        return _truncate(str(result))


def record(role: str, provider: str, model: str, messages: list[dict],
           result: dict | None = None, *, error: str = "", latency_ms: int = 0,
           ok: bool = True, engagement: str = "") -> None:
    """记录一次 LLM 调用（best-effort）。"""
    if not enabled():
        return
    try:
        from camty import platform

        store = platform.existing_store() or platform.PlatformStore()
        try:
            usage = (result or {}).get("usage") or {}
            store.add_llm_record(
                role=role, provider=provider, model=model, engagement=engagement,
                latency_ms=latency_ms,
                prompt_tokens=int(usage.get("prompt_tokens", 0) or 0),
                completion_tokens=int(usage.get("completion_tokens", 0) or 0),
                ok=ok, error=error,
                request=_messages_json(messages),
                response=_response_json(result) if result else "",
            )
        finally:
            store.close()
    except Exception:  # noqa: BLE001 - 录制失败不影响调用
        pass


def timer() -> float:
    return time.monotonic()


def elapsed_ms(started: float) -> int:
    return int((time.monotonic() - started) * 1000)
