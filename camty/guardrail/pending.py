"""面板审批队列（ARTEX intercept_pending 语义）：交互式审批等待操作员在控制台放行/拒绝。

approval.mode == "panel" 时 decide_confirm 调用 request() 阻塞等待；面板审批页
列出 pending 项，操作员 POST 决策后 resolve() 唤醒等待线程。超时/无操作员视为拒绝。
"""

from __future__ import annotations

import threading
import time
import uuid

_pending: dict[str, dict] = {}
_lock = threading.Lock()
DEFAULT_TIMEOUT = 300.0


def request(eng_name: str, adapter: str, args: dict, description: str = "",
            timeout: float = DEFAULT_TIMEOUT) -> tuple[bool, str]:
    """登记一个待审批请求并阻塞等待。返回 (approve, reason)。"""
    rid = uuid.uuid4().hex[:12]
    event = threading.Event()
    record = {
        "id": rid,
        "engagement": eng_name,
        "adapter": adapter,
        "args": args,
        "description": description[:300],
        "created_ts": time.strftime("%Y-%m-%d %H:%M:%S"),
        "event": event,
        "decision": None,
        "reason": "",
    }
    with _lock:
        _pending[rid] = record
    resolved = event.wait(timeout)
    with _lock:
        rec = _pending.pop(rid, None)
    if not resolved or rec is None or rec.get("decision") is None:
        return False, "等待面板审批超时或已取消"
    return bool(rec["decision"]), str(rec.get("reason", ""))[:200]


def resolve(rid: str, approve: bool, reason: str = "") -> bool:
    with _lock:
        rec = _pending.get(rid)
        if not rec:
            return False
        rec["decision"] = bool(approve)
        rec["reason"] = (reason or "")[:200]
        rec["event"].set()
        return True


def list_pending(eng_name: str | None = None) -> list[dict]:
    with _lock:
        items = [dict(v) for v in _pending.values()]
    out = []
    for item in items:
        item.pop("event", None)
        if eng_name and item.get("engagement") != eng_name:
            continue
        out.append(item)
    return out


def cancel_all(eng_name: str | None = None, reason: str = "已取消") -> int:
    with _lock:
        targets = [v for v in _pending.values()
                   if eng_name is None or v.get("engagement") == eng_name]
        for rec in targets:
            rec["decision"] = False
            rec["reason"] = reason
            rec["event"].set()
        return len(targets)
