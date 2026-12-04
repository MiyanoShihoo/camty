"""append-only JSONL 审计 + 哈希链防篡改。

每条记录包含 prev（上一条 hash）与 hash（sha256(本条 canonical JSON)），
任何局部修改/删除/插入都会让 verify() 断链。

在此之上补三层检测/防护：
- seq 单调序列 + 可选 HMAC（CAMTY_AUDIT_KEY）：检测"篡改全部记录并重算整条链"；
- 锚定 (count, head_hash)：由 Engagement.save_state()/报告生成写入 state.db，
  verify(anchors=...) 比对文件条数与锚定位置 hash，检测"尾部截断"。
  旧格式（无 seq/hmac）条目兼容跳过。
- 跨进程追加：引擎与面板/外部脚本同时写同一个 audit.jsonl 时，链头只在本进程
  内存里，另一进程追加的条目对它不可见，它写出的下一条 prev 对不上、seq 重复。
  record() 追加前先在跨进程文件锁（audit.jsonl.lock）内核对文件尾部，有新增行
  就重读并更新链头与 seq，再追加。

损坏的尾行（进程被杀时写到一半）不会被静默归零后接着写：__init__ 明确抛
AuditError；确认后设 CAMTY_AUDIT_RECOVER=1 显式恢复——给残行补换行使其独立成行
（不改写、不删除既有内容），从最后一条完好记录续链，并写入 audit-recover 标记。
verify() 对损坏行给出 (False, 行下标) 的结论，人读的行号在 last_problem。
record() 入口按键名脱敏凭据（redact_args）：适配器刻意只记条数的审计行，不应被
引擎/runner 门控路径用完整 args 写回明文。
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac as hmac_mod
import json
import os
import re
import threading
import time
from dataclasses import dataclass, replace
from pathlib import Path

_AUDIT_KEY_ENV = "CAMTY_AUDIT_KEY"
_RECOVER_ENV = "CAMTY_AUDIT_RECOVER"

# 审计留痕必须脱敏的键名（归一后等于或以其结尾）。另带复数/缩写形态：hashes 是
# hashcrack 的待破解哈希列表，creds 是 impacket 类工具的凭据参数。
_SENSITIVE_KEYS = ("password", "pass", "passwd", "pwd", "secret", "token", "apikey",
                   "nthash", "lmhash", "hash", "cookie", "authorization", "credentials",
                   "privatekey", "passwords", "hashes", "secrets", "cookies", "creds")
_KEY_NORM_RE = re.compile(r"[^a-z0-9]")


class AuditError(RuntimeError):
    """审计文件损坏/不可读写：拒绝在损坏的链尾上继续追加。"""


def _canonical(entry: dict) -> str:
    return json.dumps(entry, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _entry_hash(entry: dict) -> str:
    return hashlib.sha256(_canonical(entry).encode("utf-8")).hexdigest()


def _entry_hmac(key: str, entry: dict) -> str:
    """HMAC-SHA256(key, canonical(含 hash 的完整条目))。"""
    mac = hmac_mod.new(key.encode("utf-8"), _canonical(entry).encode("utf-8"), hashlib.sha256)
    return mac.hexdigest()


def _audit_key() -> str:
    return os.environ.get(_AUDIT_KEY_ENV, "")


def _recover_allowed() -> bool:
    return os.environ.get(_RECOVER_ENV) == "1"


def _sensitive_key(key) -> bool:
    norm = _KEY_NORM_RE.sub("", str(key).lower())
    return any(norm == name or norm.endswith(name) for name in _SENSITIVE_KEYS)


def _masked(value) -> str:
    """脱敏值：只留长度信息（容器记条数），便于对照原始参数规模。"""
    size = len(value) if isinstance(value, (str, list, tuple, set, frozenset, dict)) else len(str(value))
    return f"<redacted:len={size}>"


def _redact(value):
    if isinstance(value, dict):
        return {k: (_masked(v) if _sensitive_key(k) else _redact(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact(v) for v in value]
    if isinstance(value, tuple):
        return tuple(_redact(v) for v in value)
    if isinstance(value, set):
        return {_redact(v) for v in value}
    if isinstance(value, frozenset):
        return frozenset(_redact(v) for v in value)
    return value


def redact_args(args: dict) -> dict:
    """审计/留痕前脱敏：键名归一（小写、去非字母数字）后等于或以敏感键名结尾的值，
    替换成 "<redacted:len=N>"（N 为原值长度，容器为条数）。递归处理嵌套 dict/list，
    返回新对象，不改入参。domain_pass / API_KEY / c2_token / Cookie 在其列；
    session_name / session_id / finding_id / c2_url 不在其列。"""
    return _redact(args)


class _FileLock:
    """跨进程建议锁（锁文件 <audit>.lock）：Windows 用 msvcrt.locking，POSIX 用 fcntl.flock。

    拿不到锁（文件系统不支持、目录只读等）返回 False——调用方退化为只有进程内锁，
    不阻断审计写入；由此产生的断链由 verify() 暴露。
    """

    def __init__(self, path: Path):
        self.path = path
        self._fh = None

    def acquire(self) -> bool:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fh = open(self.path, "a+b")
            try:
                if self.path.stat().st_size == 0:  # msvcrt.locking 要求文件里至少有 1 字节
                    fh.write(b"\0")
                    fh.flush()
                fh.seek(0)
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)  # 冲突时每秒重试，10 次后抛 OSError
                else:
                    import fcntl
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            except BaseException:
                fh.close()
                raise
            self._fh = fh
            return True
        except OSError:
            return False

    def release(self) -> None:
        fh, self._fh = self._fh, None
        if fh is None:
            return
        try:
            fh.seek(0)
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            fh.close()


def _split_lines(raw: bytes) -> list[tuple[bytes, bool, bool]]:
    """字节流 → [(去掉 LF 或 CRLF 的行内容, 是否以换行结尾, 是否 CRLF)]。"""
    if not raw:
        return []
    out = []
    parts = raw.split(b"\n")
    for i, part in enumerate(parts):
        last = i == len(parts) - 1
        if last and part == b"" and raw.endswith(b"\n"):
            break  # 结尾换行之后的空片段不是一行
        crlf = not last and part.endswith(b"\r")
        out.append((part[:-1] if crlf else part, not last, crlf))
    return out


def _entry_hash_at(raw: bytes, index: int) -> str:
    """第 index 个非空行（与 entries() 下标一致）的 hash；损坏行返回空串。"""
    seen = 0
    for line, _terminated, _crlf in _split_lines(raw):
        if not line.strip():
            continue
        if seen == index:
            try:
                entry = json.loads(line.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                return ""
            return str(entry.get("hash") or "") if isinstance(entry, dict) else ""
        seen += 1
    return ""


def _check_chain(raw: bytes, key: str, anchors: list[dict] | None) -> tuple[bool, int | None, str | None]:
    """验链核心：返回 (ok, 首个断裂位置, 结论原文)。断裂位置与 entries() 下标一致。"""
    prev = ""
    expected_seq: int | None = None
    index = 0  # 非空行序号 = entries() 下标
    total = 0
    for lineno, (line, terminated, _crlf) in enumerate(_split_lines(raw), 1):
        if not line.strip():
            continue
        index = total
        total += 1
        try:
            entry = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            suffix = "" if terminated else "（无换行结尾，写到一半）"
            return False, index, f"第 {lineno} 行损坏{suffix}：不是完整 JSON"
        if not isinstance(entry, dict):
            return False, index, f"第 {lineno} 行不是审计记录（JSON 对象以外的内容）"
        if "hash" not in entry or "prev" not in entry:
            return False, index, f"第 {lineno} 行缺少 hash/prev"
        if entry["prev"] != prev:
            return False, index, f"第 {lineno} 行 prev 与上一条 hash 不衔接（被改写/插入，或跨进程无锁追加）"
        body = {k: v for k, v in entry.items() if k not in ("hash", "hmac")}
        if _entry_hash(body) != entry["hash"]:
            return False, index, f"第 {lineno} 行内容与 hash 不符（被修改）"
        if key:
            if "hmac" not in entry:
                return False, index, f"第 {lineno} 行缺少 HMAC"
            signed = {k: v for k, v in entry.items() if k != "hmac"}
            if _entry_hmac(key, signed) != entry["hmac"]:
                return False, index, f"第 {lineno} 行 HMAC 校验失败"
        if "seq" in entry:
            seq = entry["seq"]
            # 含 seq 的条目必须严格 +1 连续；旧格式条目无 seq，兼容跳过
            if type(seq) is not int:
                return False, index, f"第 {lineno} 行 seq 应为整数"
            if expected_seq is not None and seq != expected_seq:
                return False, index, f"第 {lineno} 行 seq 不连续（{seq}，期望 {expected_seq}）"
            expected_seq = seq + 1
        prev = entry["hash"]
    for anchor in anchors or []:
        cnt = anchor.get("count")
        if type(cnt) is not int:
            return False, total, "锚定条数无效（count 应为整数）"
        if cnt < 0:
            return False, total, f"锚定条数 {cnt} 不能为负数"
        if cnt > total:
            return False, total, f"锚定条数 {cnt} 超出文件实际条数 {total}（尾部被截断）"
        head = str(anchor.get("head_hash") or "")
        if cnt > 0 and _entry_hash_at(raw, cnt - 1) != head:
            return False, cnt - 1, f"第 {cnt} 条与锚定 hash 不符（锚定位置被改写或截断后重写）"
    return True, None, None


def verify_file(path: str | Path, anchors: list[dict] | None = None) -> tuple[bool, int | None, str | None]:
    """只读验链，不构造 Audit（文件尾行损坏时 Audit() 会按设计报错，这里仍能给出结论）。

    返回 (ok, 首个断裂位置, 结论原文)，语义同 Audit.verify()；anchors 同其参数。
    """
    try:
        raw = Path(path).read_bytes() if Path(path).exists() else b""
    except OSError as exc:
        return False, None, f"审计文件不可读: {exc}"
    return _check_chain(raw, _audit_key(), anchors)


@dataclass
class _Tail:
    """同一文件位置的字节游标、物理行数、非空记录数与链头。"""
    size: int = 0
    line_no: int = 0
    count: int = 0
    last_hash: str = ""
    last_seq: int = 0
    crlf: bool = os.linesep == "\r\n"
    needs_newline: bool = False
    suffix_start: int = 0
    suffix_digest: bytes = b""

    def remember_suffix(self, raw: bytes) -> None:
        """记住末条非空行、其前的 LF（若有）及其后空行，供下次定位游标。"""
        start = max(0, raw.rfind(b"\n", 0, len(raw.rstrip())))
        self.suffix_start = self.size - len(raw) + start
        self.suffix_digest = hashlib.sha256(memoryview(raw)[start:]).digest()


class Audit:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._lock = threading.Lock()
        self._lock_path = self.path.with_name(self.path.name + ".lock")
        self._tail = _Tail()
        self.last_problem: str | None = None  # verify()/尾部核对最近一次给出的人读结论
        with self._lock:
            with self._file_lock():
                self._sync_tail()

    @contextlib.contextmanager
    def _file_lock(self):
        lock = _FileLock(self._lock_path)
        try:
            yield lock.acquire()
        finally:
            lock.release()

    # ---- 链头维护 ----

    def _sync_tail(self, *, write_recovery: bool = True) -> _Tail:
        """持锁验证游标处的尾行，仅解析新增字节。文件变短、尾行被改写或未分行的
        记录被续写时，从头定位物理行。截去完整记录时保留已知链头以揭示截短。
        """
        previous = self._tail
        try:
            with open(self.path, "rb") as fh:
                size = os.fstat(fh.fileno()).st_size
                truncated = size < previous.size
                if truncated:
                    self.last_problem = f"审计文件被截短: {previous.size} → {size} 字节"
                base = _Tail(crlf=previous.crlf) if truncated else previous
                fh.seek(base.suffix_start)
                raw = fh.read()
                known = base.size - base.suffix_start
                if known:
                    matches = hashlib.sha256(memoryview(raw)[:known]).digest() == base.suffix_digest
                    if matches and len(raw) == known:
                        return previous
                    if not matches or base.needs_newline:
                        if base.suffix_start:
                            fh.seek(0)
                            raw = fh.read()
                        base = _Tail(crlf=previous.crlf)
                        known = 0
        except FileNotFoundError:
            if previous.size:
                self.last_problem = f"审计文件被删除: {self.path}"
                self._tail = replace(previous, size=0, line_no=0, needs_newline=False,
                                     suffix_start=0, suffix_digest=b"")
            return self._tail
        except OSError as exc:
            raise AuditError(f"审计文件不可读: {self.path}: {exc}") from exc
        tail = replace(base, size=base.suffix_start + len(raw), needs_newline=bool(raw) and not raw.endswith(b"\n"))
        damaged: tuple[int, int] | None = None
        for line, terminated, crlf in _split_lines(raw[known:]):
            tail.line_no += 1
            if terminated:
                tail.crlf = crlf
            if not line.strip():
                continue
            tail.count += 1
            try:
                entry = json.loads(line.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                entry = None
            if isinstance(entry, dict):
                damaged = None
                if entry.get("hash"):
                    tail.last_hash = entry["hash"]
                seq = entry.get("seq")
                if isinstance(seq, int) and seq > tail.last_seq:
                    tail.last_seq = seq
            else:
                damaged = (tail.line_no, len(line))
                self.last_problem = f"审计文件第 {tail.line_no} 行不是审计记录，verify() 会在此报断"
        if damaged is None:
            if truncated and tail.count < previous.count:
                tail.count = previous.count
                tail.last_hash = previous.last_hash
                tail.last_seq = previous.last_seq
            tail.remember_suffix(raw)
            self._tail = tail
            return tail
        self._tail = base
        line_no, length = damaged
        if not _recover_allowed():
            state = "无换行结尾，写到一半" if tail.needs_newline and line_no == tail.line_no else "不是完整 JSON"
            raise AuditError(
                f"审计文件 {self.path} 第 {line_no} 行损坏（{state}，{length} 字节），"
                f"拒绝在损坏的链尾上续写。确认后设置 {_RECOVER_ENV}=1 显式恢复。")
        if write_recovery:
            self._append(tail, {
                "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
                "adapter": "audit-recover",
                "args": {"damaged_line": line_no, "damaged_bytes": length},
                "ok": False,
                "note": f"{_RECOVER_ENV}=1 显式恢复：损坏行原样保留，自此从最后一条完好记录续链",
                "seq": tail.last_seq + 1,
                "prev": tail.last_hash,
            })
        return tail

    def _append(self, tail: _Tail, entry: dict) -> None:
        entry["hash"] = _entry_hash(entry)
        key = _audit_key()
        if key:
            entry["hmac"] = _entry_hmac(key, entry)
        newline = "\r\n" if tail.crlf else "\n"
        text = (newline if tail.needs_newline else "") + json.dumps(entry, ensure_ascii=False) + newline
        data = text.encode("utf-8")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "ab") as fh:
            fh.write(data)
        suffix = b"\n" + data if tail.size and not tail.needs_newline else data
        tail.needs_newline = False
        tail.size += len(data)
        tail.remember_suffix(suffix)
        tail.line_no += 1
        tail.last_hash = entry["hash"]
        tail.last_seq = entry["seq"]
        tail.count += 1
        self._tail = tail

    # ---- 对外接口 ----

    def record(self, adapter: str, args: dict, ok: bool = True, note: str = "") -> None:
        args = redact_args(args)
        with self._lock:
            with self._file_lock():
                tail = self._sync_tail()
                self._append(tail, {
                    "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "adapter": adapter,
                    "args": args,
                    "ok": ok,
                    "note": note,
                    "seq": tail.last_seq + 1,
                    "prev": tail.last_hash,
                })

    def entries(self) -> list[dict]:
        """全部可解析的条目；损坏行跳过——完整性与损坏行号以 verify() 为准。"""
        try:
            raw = self.path.read_bytes() if self.path.exists() else b""
        except OSError:
            return []
        out = []
        for line, _terminated, _crlf in _split_lines(raw):
            if not line.strip():
                continue
            try:
                entry = json.loads(line.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                continue
            if isinstance(entry, dict):
                out.append(entry)
        return out

    def snapshot(self) -> tuple[int, str]:
        """当前 (条数, 链头 hash)，供锚定写入与外部存档。先核对尾部，别的进程追加的条目也算进来。"""
        with self._lock:
            with self._file_lock():
                tail = self._sync_tail(write_recovery=False)
                return tail.count, tail.last_hash

    def verify(self, anchors: list[dict] | None = None) -> tuple[bool, int | None]:
        """校验哈希链完整性。返回 (ok, 首个断裂位置)；结论原文在 last_problem。

        断裂位置是与 entries() 一致的下标：条目被改/prev 不衔接/seq 断层/行损坏；
        锚点条数超出文件时为文件条数。损坏行（截断或不是 JSON）给出 (False, 下标) 而不是抛异常。
        anchors: 锚定列表（{"count": n, "head_hash": h}，来自 state.db anchor 表
        或外部存档），用于检测哈希链天然不可见的尾部截断与全量重写。
        """
        ok, bad, self.last_problem = verify_file(self.path, anchors)
        return ok, bad
