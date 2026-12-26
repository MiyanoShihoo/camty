"""工作空间文件管理（ARTEX workspace 语义）：在允许根目录内浏览/读写/上传/下载/删除。

根目录（CAMTY_WORKSPACE_DIR）默认：当前交战目录（若给定 engagement）或仓库根目录。
路径全部经 _resolve 规范化并限制在根目录内（拒绝 .. 穿越与绝对路径逃逸）。
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

MAX_READ_BYTES = 2 * 1024 * 1024


class WorkspaceError(RuntimeError):
    pass


def workspace_root(engagement_dir: str | Path | None = None) -> Path:
    raw = os.environ.get("CAMTY_WORKSPACE_DIR", "").strip()
    if raw:
        return Path(raw).expanduser().resolve()
    if engagement_dir:
        return Path(engagement_dir).resolve()
    return Path.cwd().resolve()


def _resolve(root: Path, rel: str) -> Path:
    rel = (rel or "").replace("\\", "/").strip()
    if rel.startswith("/") or (len(rel) > 1 and rel[1] == ":"):
        raise WorkspaceError("不允许绝对路径")
    target = (root / rel).resolve()
    if target != root and root not in target.parents:
        raise WorkspaceError("路径越界（禁止访问工作空间之外的路径）")
    return target


def _rel(root: Path, target: Path) -> str:
    try:
        return target.relative_to(root).as_posix()
    except ValueError:
        return target.as_posix()


def _entry(root: Path, path: Path) -> dict:
    try:
        st = path.stat()
        mtime = int(st.st_mtime)
        size = 0 if path.is_dir() else st.st_size
    except OSError:
        mtime, size = 0, 0
    return {"name": path.name, "path": _rel(root, path), "is_dir": path.is_dir(),
            "size": size, "mtime": mtime}


def list_dir(root: Path, rel: str = "") -> dict:
    target = _resolve(root, rel)
    if not target.exists():
        raise WorkspaceError(f"目录不存在: {rel}")
    if not target.is_dir():
        raise WorkspaceError(f"不是目录: {rel}")
    entries = []
    try:
        for child in sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
            entries.append(_entry(root, child))
    except OSError as exc:
        raise WorkspaceError(f"读取目录失败: {exc}") from exc
    return {"root": str(root), "path": _rel(root, target), "entries": entries}


def read_file(root: Path, rel: str) -> dict:
    target = _resolve(root, rel)
    if not target.is_file():
        raise WorkspaceError(f"文件不存在: {rel}")
    try:
        size = target.stat().st_size
    except OSError as exc:
        raise WorkspaceError(f"读取失败: {exc}") from exc
    if size > MAX_READ_BYTES:
        raise WorkspaceError(f"文件过大（{size} 字节），仅支持预览不超过 {MAX_READ_BYTES} 字节的文件")
    try:
        content = target.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise WorkspaceError(f"读取失败: {exc}") from exc
    return {"path": _rel(root, target), "name": target.name, "size": size, "content": content}


def write_file(root: Path, rel: str, content: str) -> dict:
    target = _resolve(root, rel)
    if target == root:
        raise WorkspaceError("不能写入根目录本身")
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    except OSError as exc:
        raise WorkspaceError(f"写入失败: {exc}") from exc
    return {"ok": True, "path": _rel(root, target), "size": target.stat().st_size}


def mkdir(root: Path, rel: str) -> dict:
    target = _resolve(root, rel)
    if target == root:
        raise WorkspaceError("目录名不能为空")
    try:
        target.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise WorkspaceError(f"创建目录失败: {exc}") from exc
    return {"ok": True, "path": _rel(root, target)}


def delete_path(root: Path, rel: str) -> dict:
    target = _resolve(root, rel)
    if target == root:
        raise WorkspaceError("不能删除工作空间根目录")
    if not target.exists():
        raise WorkspaceError(f"路径不存在: {rel}")
    try:
        if target.is_dir():
            shutil.rmtree(target)
        else:
            target.unlink()
    except OSError as exc:
        raise WorkspaceError(f"删除失败: {exc}") from exc
    return {"ok": True, "path": _rel(root, target)}


def save_upload(root: Path, rel_dir: str, filename: str, data: bytes) -> dict:
    """上传文件到指定目录（文件名净化，拒绝路径分隔符）。"""
    name = os.path.basename(str(filename or "").replace("\\", "/"))
    if not name or name in (".", ".."):
        raise WorkspaceError("非法文件名")
    directory = _resolve(root, rel_dir) if rel_dir else root
    if not directory.is_dir():
        raise WorkspaceError(f"目标目录不存在: {rel_dir}")
    target = _resolve(root, _rel(root, directory / name))
    try:
        target.write_bytes(data)
    except OSError as exc:
        raise WorkspaceError(f"上传写入失败: {exc}") from exc
    return {"ok": True, "path": _rel(root, target), "size": len(data)}
