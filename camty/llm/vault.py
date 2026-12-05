"""密钥 vault 加密（需 cryptography 包）。

格式：{"encrypted": true, "salt": <b64>, "payload": <fernet token>}
主密钥来自环境变量 CAMTY_MASTER_KEY。

写入语义（P2-8 收紧）：cryptography 缺失时默认拒绝写入新密钥（RuntimeError，
提示安装 cryptography）；仅当显式设置 CAMTY_ALLOW_PLAINTEXT_KEYS=1 才允许
明文兜底（返回 {"encrypted": false, "payload": ...} 标记 blob 并发 warning）。
保存明文前由 router 检查目标库的加密标记。
"""

from __future__ import annotations

import base64
import hashlib
import os
import tempfile
import time
import warnings
from contextlib import contextmanager
from pathlib import Path

_LOCK_TIMEOUT_SECONDS = 5

if os.name == "nt":
    import ctypes
    import msvcrt
    import secrets
    from ctypes import wintypes

    class _SecurityAttributes(ctypes.Structure):
        _fields_ = [("length", wintypes.DWORD), ("descriptor", ctypes.c_void_p),
                    ("inherit_handle", wintypes.BOOL)]

    class _FileIdInfo(ctypes.Structure):
        _fields_ = [("volume_serial", ctypes.c_uint64), ("file_id", ctypes.c_ubyte * 16)]

    _advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    _kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    _get_security = _advapi.GetFileSecurityW
    _get_security.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p,
                              wintypes.DWORD, ctypes.POINTER(wintypes.DWORD))
    _get_security.restype = wintypes.BOOL
    _set_control = _advapi.SetSecurityDescriptorControl
    _set_control.argtypes = (ctypes.c_void_p, wintypes.WORD, wintypes.WORD)
    _set_control.restype = wintypes.BOOL
    _set_security = _advapi.SetKernelObjectSecurity
    _set_security.argtypes = (wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p)
    _set_security.restype = wintypes.BOOL
    _from_sddl = _advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW
    _from_sddl.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
                           ctypes.POINTER(wintypes.DWORD))
    _from_sddl.restype = wintypes.BOOL
    _create_file = _kernel.CreateFileW
    _create_file.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                             ctypes.POINTER(_SecurityAttributes), wintypes.DWORD,
                             wintypes.DWORD, wintypes.HANDLE)
    _create_file.restype = wintypes.HANDLE
    _kernel.LocalFree.argtypes = (ctypes.c_void_p,)
    _kernel.LocalFree.restype = ctypes.c_void_p
    _kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    _kernel.CloseHandle.restype = wintypes.BOOL

    _get_file_info = _kernel.GetFileInformationByHandleEx
    _get_file_info.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD)
    _get_file_info.restype = wintypes.BOOL
    _create_mutex = _kernel.CreateMutexExW
    _create_mutex.argtypes = (ctypes.c_void_p, wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD)
    _create_mutex.restype = wintypes.HANDLE
    _wait_mutex = _kernel.WaitForSingleObject
    _wait_mutex.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    _wait_mutex.restype = wintypes.DWORD
    _release_mutex = _kernel.ReleaseMutex
    _release_mutex.argtypes = (wintypes.HANDLE,)
    _release_mutex.restype = wintypes.BOOL

    _DACL = 0x4
    _LABEL = 0x10  # LABEL_SECURITY_INFORMATION 只查询 mandatory label，无需读取审计 SACL
    _VAULT_SECURITY = 0x1 | 0x2 | _DACL | _LABEL
    _SE_DACL_AUTO_INHERIT_REQ = 0x100
    _GENERIC_WRITE = 0x40000000
    _WRITE_DAC = 0x40000
    _WRITE_OWNER = 0x80000
    _DELETE = 0x10000
    _FILE_SHARE_DELETE = 0x4
    _CREATE_NEW = 1
    _FILE_ATTRIBUTE_NORMAL = 0x80

    def _directory_mutex_name(directory: Path) -> str:
        # OPEN_EXISTING + FILE_FLAG_BACKUP_SEMANTICS 允许打开目录；只请求读属性。
        handle = _create_file(str(directory), 0x80, 0x7, None, 3, 0x02000000, None)
        if handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            identity = _FileIdInfo()
            if not _get_file_info(handle, 18, ctypes.byref(identity), ctypes.sizeof(identity)):  # FileIdInfo
                raise ctypes.WinError(ctypes.get_last_error())
            if not any(identity.file_id):
                raise OSError("无法确定 vault 目录身份，已取消保存")
            return f"Global\\Camty.Vault.{identity.volume_serial:x}.{bytes(identity.file_id).hex()}"
        finally:
            _kernel.CloseHandle(handle)

    def _windows_security(path: Path, fields: int) -> bytes:
        size = wintypes.DWORD()
        _get_security(str(path), fields, None, 0, ctypes.byref(size))
        error = ctypes.get_last_error()
        if error != 122:  # ERROR_INSUFFICIENT_BUFFER
            raise ctypes.WinError(error)
        buffer = ctypes.create_string_buffer(size.value)
        if not _get_security(str(path), fields, buffer, len(buffer), ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        return buffer.raw[:size.value]

    def _owner_only_security() -> bytes:
        descriptor = ctypes.c_void_p()
        size = wintypes.DWORD()
        if not _from_sddl("D:P(A;;FA;;;OW)", 1, ctypes.byref(descriptor), ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return ctypes.string_at(descriptor, size.value)
        finally:
            _kernel.LocalFree(descriptor)


@contextmanager
def vault_save_lock(path: Path):
    """锁住父目录对应的保存事务；同目录的库共享锁，原子替换不会改变锁的身份。"""
    if os.name == "nt":
        name = _directory_mutex_name(path.parent)
        handle = _create_mutex(None, name, 0, 0x100000 | 0x1)  # SYNCHRONIZE | MUTEX_MODIFY_STATE
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            status = _wait_mutex(handle, int(_LOCK_TIMEOUT_SECONDS * 1000))
            if status == 0x102:  # WAIT_TIMEOUT
                raise TimeoutError("等待 vault 保存锁超时")
            if status not in (0, 0x80):  # WAIT_OBJECT_0 或前一持有者退出后的 WAIT_ABANDONED
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                yield
            finally:
                if not _release_mutex(handle):
                    raise ctypes.WinError(ctypes.get_last_error())
        finally:
            _kernel.CloseHandle(handle)
    else:
        import fcntl

        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            deadline = time.monotonic() + _LOCK_TIMEOUT_SECONDS
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError("等待 vault 保存锁超时") from None
                    time.sleep(min(0.05, remaining))
            yield
        finally:
            os.close(fd)


def vault_permissions(path: Path) -> bytes | None:
    """读取 Windows 所有者、组、DACL 和 mandatory integrity label。"""
    if os.name == "nt":
        try:
            return _windows_security(path, _VAULT_SECURITY)
        except FileNotFoundError:
            try:
                path.lstat()
            except FileNotFoundError:
                return None
            raise
    return None


def _discard_temp(path: Path) -> None:
    try:
        path.unlink()
    except OSError as exc:
        # 清理失败必须上报，不能作为目标文件短暂占用而创建下一份明文。
        raise OSError(f"无法清理本次 vault 暂存文件 {path.name}") from exc


def _create_vault_temp(path: Path, permissions: bytes | None) -> tuple[int, Path]:
    """在同目录独占创建临时文件，返回前核实写入权限边界。"""
    if os.name != "nt":
        fd, name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
        return fd, Path(name)

    descriptor = permissions if permissions is not None else _owner_only_security()
    buffer = ctypes.create_string_buffer(descriptor)
    attributes = _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), ctypes.addressof(buffer), False)
    name = path.with_name(f".{path.name}.{secrets.token_hex(16)}.tmp")
    access = _GENERIC_WRITE | _DELETE | _WRITE_DAC | _WRITE_OWNER
    handle = _create_file(str(name), access, _FILE_SHARE_DELETE, ctypes.byref(attributes),
                          _CREATE_NEW, _FILE_ATTRIBUTE_NORMAL, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        if permissions is not None:
            # CreateFileW 可以清除 SE_DACL_AUTO_INHERITED。在空文件的独占句柄上
            # 请求保留自动继承状态，再核对实际描述符。
            if not _set_control(buffer, _SE_DACL_AUTO_INHERIT_REQ, _SE_DACL_AUTO_INHERIT_REQ):
                raise ctypes.WinError(ctypes.get_last_error())
            if not _set_security(handle, _DACL, buffer):
                raise ctypes.WinError(ctypes.get_last_error())
        fields = _VAULT_SECURITY if permissions is not None else _DACL
        actual = _windows_security(name, fields)
        if permissions is not None and actual != descriptor:
            # Windows 创建文件时可能省略原标签（例如 medium / NO_READ_UP）。
            if not _set_security(handle, _LABEL, buffer):
                raise ctypes.WinError(ctypes.get_last_error())
            actual = _windows_security(name, fields)
        if actual != descriptor:
            raise OSError("无法在临时文件上保留 vault 权限或完整性标签，已取消保存")
        fd = msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY | os.O_NOINHERIT)
    except BaseException:
        try:
            _discard_temp(name)
        finally:
            _kernel.CloseHandle(handle)
        raise
    return fd, name


@contextmanager
def staged_vault(path: Path, permissions: bytes | None):
    """保持同一个句柄直到替换或删除完成，Windows 普通读取句柄无法抢占暂存文件。"""
    fd, name = _create_vault_temp(path, permissions)
    try:
        yield fd, name
    except BaseException:
        _discard_temp(name)
        raise
    finally:
        try:
            os.close(fd)
        except OSError as exc:
            raise OSError("关闭 vault 暂存文件句柄失败") from exc


PLAINTEXT_ENV = "CAMTY_ALLOW_PLAINTEXT_KEYS"
PBKDF2_ROUNDS = 600_000


def _fernet_cls():
    try:
        from cryptography.fernet import Fernet

        return Fernet
    except ImportError:
        return None


HAS_CRYPTO = _fernet_cls() is not None


def plaintext_fallback_allowed() -> bool:
    """明文兜底必须显式 opt-in：仅当 CAMTY_ALLOW_PLAINTEXT_KEYS 恰为 "1"。"""
    return os.environ.get(PLAINTEXT_ENV, "") == "1"


def _derive_key(master: str, salt: bytes) -> bytes:
    raw = hashlib.pbkdf2_hmac("sha256", master.encode("utf-8"), salt, PBKDF2_ROUNDS, 32)
    return base64.urlsafe_b64encode(raw)


def encrypt_text(text: str, master: str) -> dict:
    Fernet = _fernet_cls()
    if Fernet is None:
        if plaintext_fallback_allowed():
            warnings.warn(
                f"cryptography 未安装，密钥将以明文写入（{PLAINTEXT_ENV}=1）；"
                "请尽快安装 cryptography 并加密 vault",
                stacklevel=2,
            )
            return {"encrypted": False,
                    "warning": f"明文存储（{PLAINTEXT_ENV}=1）",
                    "payload": text}
        raise RuntimeError(
            "cryptography 未安装，默认拒绝以明文写入密钥: pip install cryptography；"
            f"如确需明文兜底，显式设置 {PLAINTEXT_ENV}=1"
        )
    salt = os.urandom(16)
    token = Fernet(_derive_key(master, salt)).encrypt(text.encode("utf-8")).decode("ascii")
    return {"encrypted": True, "salt": base64.b64encode(salt).decode("ascii"), "payload": token}


def decrypt_text(blob: dict, master: str) -> str:
    if blob.get("encrypted") is False:
        # encrypt_text 明文兜底产生的标记 blob：写入时已获显式同意，读取不设二次门禁
        return blob["payload"]
    Fernet = _fernet_cls()
    if Fernet is None:
        raise RuntimeError("vault 已加密但本机未安装 cryptography: pip install cryptography")
    salt = base64.b64decode(blob["salt"])
    return Fernet(_derive_key(master, salt)).decrypt(blob["payload"].encode("ascii")).decode("utf-8")
