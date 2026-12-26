"""运行时日志环形缓冲：把 logging 记录收集到内存供控制台「日志」页查看。"""

from __future__ import annotations

import logging
import threading
import time
from collections import deque

_MAX = 500
_buffer: deque[dict] = deque(maxlen=_MAX)
_lock = threading.Lock()
_installed = False


class _RingHandler(logging.Handler):
    def emit(self, record: logging.LogRecord) -> None:
        try:
            item = {
                "ts": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(record.created)),
                "level": record.levelname,
                "logger": record.name,
                "message": self.format(record)[:2000],
            }
            with _lock:
                _buffer.append(item)
        except Exception:  # noqa: BLE001 - 日志处理器异常不能影响业务
            pass


def install() -> None:
    """挂载到 root logger（幂等）。"""
    global _installed
    if _installed:
        return
    handler = _RingHandler()
    handler.setFormatter(logging.Formatter("%(message)s"))
    handler.setLevel(logging.INFO)
    root = logging.getLogger()
    root.addHandler(handler)
    if root.level > logging.INFO or root.level == logging.NOTSET:
        root.setLevel(logging.INFO)
    _installed = True


def entries(limit: int = 200, level: str = "", q: str = "") -> list[dict]:
    with _lock:
        items = list(_buffer)
    if level:
        items = [i for i in items if i["level"].upper() == level.upper()]
    if q:
        needle = q.lower()
        items = [i for i in items
                 if needle in i["message"].lower() or needle in i["logger"].lower()]
    return items[-limit:]


def append(level: str, message: str, logger: str = "camty") -> None:
    with _lock:
        _buffer.append({"ts": time.strftime("%Y-%m-%d %H:%M:%S"),
                        "level": level.upper(), "logger": logger,
                        "message": str(message)[:2000]})
