"""外部工具解析：工具目录 → 用户 pip Scripts → PATH。

工具目录来自环境变量 CAMTY_TOOLS_DIR（os.pathsep 分隔多个目录：
Windows 为 ;，POSIX 为 :），未设置时无默认目录。另自动纳入用户
site 的脚本目录（Windows Scripts / POSIX bin，pip --user 安装的
安全工具脚本，如 impacket 的 GetUserSPNs.py）。
"""

from __future__ import annotations

import json
import os
import shutil
import site
from pathlib import Path

DEFAULT_TOOLS_DIRS = []


class ToolUnavailable(RuntimeError):
    pass


def _user_scripts_dir() -> Path | None:
    try:
        if os.name == "nt":
            candidate = Path(site.USER_SITE).parent / "Scripts"
        else:
            candidate = Path(site.USER_BASE) / "bin"  # Linux: ~/.local/bin
        return candidate if candidate.is_dir() else None
    except Exception:  # noqa: BLE001 - site 布局差异/-S 下 USER_BASE 为 None 等不阻塞
        return None


def _vendor_bin_dir() -> Path | None:
    """vendor 化依赖的脚本目录（pip --target 落点）。"""
    candidate = Path(__file__).resolve().parent.parent / "vendor" / "bin"
    return candidate if candidate.is_dir() else None


def tools_dirs() -> list[Path]:
    raw = os.environ.get("CAMTY_TOOLS_DIR", "")
    if raw.strip():
        dirs = [Path(p.strip()) for p in raw.split(os.pathsep) if p.strip()]
    else:
        dirs = [Path(d) for d in DEFAULT_TOOLS_DIRS]
    for extra in (_vendor_bin_dir(), _user_scripts_dir()):
        if extra and extra not in dirs:
            dirs.append(extra)
    return dirs


CUSTOM_TOOLS_FILE_ENV = "CAMTY_TOOLS_FILE"


def custom_tools_path() -> Path:
    """自定义工具映射文件：CAMTY_TOOLS_FILE，默认当前目录 tools.local.json。"""
    raw = os.environ.get(CUSTOM_TOOLS_FILE_ENV, "").strip()
    return Path(raw).expanduser() if raw else Path.cwd() / "tools.local.json"


def load_custom_tools() -> dict[str, str]:
    path = custom_tools_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    out: dict[str, str] = {}
    for k, v in data.items():
        name = str(k).strip().lower()
        target = str(v).strip()
        if name and target:
            out[name] = target
    return out


def save_custom_tools(mapping: dict[str, str]) -> Path:
    path = custom_tools_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(mapping, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def add_custom_tool(name: str, path: str) -> dict:
    """注册自定义工具路径（面板/CLI 用；优先级高于工具目录与 PATH）。"""
    name = str(name or "").strip()
    target = str(path or "").strip().strip('"')
    if not name or any(ch.isspace() for ch in name):
        raise ValueError("工具名不能为空且不能包含空白")
    if not target:
        raise ValueError("工具路径不能为空")
    p = Path(target).expanduser()
    if not p.is_file():
        raise ValueError(f"工具文件不存在: {target}")
    mapping = load_custom_tools()
    mapping[name.lower()] = str(p)
    save_custom_tools(mapping)
    return {"name": name, "path": str(p)}


def remove_custom_tool(name: str) -> bool:
    key = str(name or "").strip().lower()
    mapping = load_custom_tools()
    if key not in mapping:
        return False
    mapping.pop(key, None)
    save_custom_tools(mapping)
    return True


def find_tool(name: str) -> str | None:
    """返回工具可执行文件路径；自定义映射 > 工具目录（根 + 两层子目录）> PATH。"""
    lowered = name.lower()
    custom = load_custom_tools()
    keys = [lowered]
    if lowered.endswith(".exe"):
        keys.append(lowered[:-4])
    for key in keys:
        mapped = custom.get(key)
        if mapped and Path(mapped).is_file():
            return mapped
    exe = name if lowered.endswith(".exe") or "." in name else (
        name + (".exe" if os.name == "nt" else "")
    )
    for base in tools_dirs():
        if not base.is_dir():
            continue
        direct = base / exe
        if direct.is_file():
            return str(direct)
        for sub in base.iterdir():
            if not sub.is_dir():
                continue
            cand = sub / exe
            if cand.is_file():
                return str(cand)
            script = sub / name
            if name.lower().endswith(".py") and script.is_file():
                return str(script)
    found = shutil.which(name)
    if found:
        return str(found)
    for base in tools_dirs():
        if not base.is_dir():
            continue
        for sub in base.iterdir():
            if not sub.is_dir():
                continue
            for sub2 in sub.iterdir():
                if not sub2.is_dir():
                    continue
                cand2 = sub2 / exe
                if cand2.is_file():
                    return str(cand2)
                script2 = sub2 / name
                if name.lower().endswith(".py") and script2.is_file():
                    return str(script2)
    return None
