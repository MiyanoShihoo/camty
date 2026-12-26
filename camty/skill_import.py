"""技能导入：从单个 Markdown 文件或 ZIP 压缩包安装用户技能。

- ZIP：自动定位最浅层的 SKILL.md 作为技能根，只解压该根目录下的文件（保留
  references/scripts 等子目录），解压到临时目录后整体换入，坏包不留半成品。
- 单文件：读取 frontmatter（name/description）与正文，生成 SKILL.md。
- 名称取自 frontmatter name → ZIP 根目录名 / 文件名，经净化后校验；拒绝覆盖
  内置技能；同名用户技能需显式 overwrite。
"""

from __future__ import annotations

import io
import json
import re
import shutil
import tempfile
import zipfile
from pathlib import Path

MAX_ZIP_BYTES = 20 * 1024 * 1024
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_TOTAL_BYTES = 10 * 1024 * 1024
MAX_ENTRIES = 300

_JUNK_PARTS = {"__MACOSX", ".DS_Store", "Thumbs.db", "desktop.ini"}
_INVALID_NAME_CHARS = re.compile(r'[\s/\\:*?"<>|\x00-\x1f]')


class SkillImportError(ValueError):
    """导入失败（消息可直接展示给用户）。"""


def sanitize_skill_name(raw: str) -> str:
    """把任意名称净化为安全的技能目录名；无法净化返回空串。"""
    text = str(raw or "").strip()
    text = _INVALID_NAME_CHARS.sub("-", text)
    text = re.sub(r"-{2,}", "-", text).strip("-._")
    if not text or text in (".", "..") or ".." in text:
        return ""
    if len(text) > 64:
        text = text[:64].rstrip("-._")
    return text


def parse_frontmatter(text: str, fallback_name: str) -> tuple[str, str, str]:
    """解析 SKILL.md frontmatter → (name, description, body)。支持块标量 description。"""
    name, desc = fallback_name, ""
    body = text
    lines = text.splitlines()
    if lines and lines[0].strip() == "---":
        i = 1
        while i < len(lines):
            line = lines[i]
            if line.strip() == "---":
                body = "\n".join(lines[i + 1:]).lstrip("\n")
                break
            if line.startswith("name:"):
                name = line.split(":", 1)[1].strip().strip('"').strip("'")
            elif line.startswith("description:"):
                raw = line.split(":", 1)[1].strip()
                if raw in ("|", "|-", ">", ">-", "|+", ">+"):
                    block = []
                    i += 1
                    while i < len(lines):
                        nxt = lines[i]
                        if nxt.strip() == "---" or (nxt.strip() and not nxt.startswith((" ", "\t"))):
                            i -= 1
                            break
                        if nxt.strip():
                            block.append(nxt.strip())
                        i += 1
                    desc = " ".join(block)[:220]
                else:
                    desc = raw.strip('"').strip("'")[:220]
            i += 1
    return name, desc, body


def _derive_description(body: str) -> str:
    """从正文提取一句描述（首个非标题非空行）。"""
    for line in (body or "").splitlines():
        text = line.strip().lstrip("#").strip()
        if text and not text.startswith("```"):
            return text[:160]
    return ""


def _decode_text(data: bytes) -> str:
    for encoding in ("utf-8-sig", "utf-8", "gbk"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def _zip_entry_name(info: zipfile.ZipInfo) -> str:
    """ZIP 条目名解码：无 UTF-8 标志时按 cp437→gbk 还原（Windows 压缩包常见）。"""
    name = info.filename
    if not (info.flag_bits & 0x800):
        try:
            name = name.encode("cp437").decode("gbk")
        except (UnicodeEncodeError, UnicodeDecodeError):
            try:
                name = name.encode("cp437").decode("utf-8")
            except (UnicodeEncodeError, UnicodeDecodeError):
                pass
    return name.replace("\\", "/")


def _is_junk(path: str) -> bool:
    parts = [p for p in path.split("/") if p]
    return any(p in _JUNK_PARTS or p.startswith("._") for p in parts)


def _safe_rel(rel: str) -> str:
    rel = rel.replace("\\", "/").strip()
    if not rel or rel.startswith("/") or re.match(r"^[A-Za-z]:", rel):
        raise SkillImportError(f"压缩包含非法路径: {rel}")
    parts = [p for p in rel.split("/") if p]
    if any(p in ("..", ".") for p in parts):
        raise SkillImportError(f"压缩包含非法路径: {rel}")
    return "/".join(parts)


def _check_name_conflict(root: Path, name: str, builtin_roots: list[Path],
                         overwrite: bool) -> None:
    target = root / name
    for other in builtin_roots:
        try:
            if other.resolve() == root.resolve():
                continue
        except OSError:
            continue
        if (other / name / "SKILL.md").is_file():
            raise SkillImportError(f"已存在同名内置技能: {name}（内置技能不可覆盖）")
    if target.exists() and not (target / ".user").is_file():
        raise SkillImportError(f"目标目录已存在且不是用户技能: {name}")
    if target.exists() and not overwrite:
        raise SkillImportError(f"技能已存在: {name}（如需覆盖请确认）")


def _write_user_marker(target: Path) -> None:
    (target / ".user").write_text("camty-console\n", encoding="utf-8")


def import_zip(data: bytes, root: Path, builtin_roots: list[Path],
               overwrite: bool = False, fallback_name: str = "") -> dict:
    """从 ZIP 字节安装技能。返回 {name, files, description, overwritten}。"""
    if len(data) > MAX_ZIP_BYTES:
        raise SkillImportError("压缩包过大（上限 20MB）")
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise SkillImportError(f"不是有效的 ZIP 文件: {exc}") from exc
    with zf:
        infos = [i for i in zf.infolist() if not i.is_dir()]
        if not infos:
            raise SkillImportError("压缩包为空")
        entries = []
        for info in infos:
            name = _zip_entry_name(info)
            if _is_junk(name):
                continue
            entries.append((name, info))
        if not entries:
            raise SkillImportError("压缩包内没有可用文件")
        # 先对全部条目做路径安全校验（含前缀目录），避免根目录藏 .. 穿越
        for name, _info in entries:
            _safe_rel(name)

        # 最浅层的 SKILL.md 所在目录即技能根
        skill_md = None
        for name, info in entries:
            if Path(name).name != "SKILL.md":
                continue
            if skill_md is None or name.count("/") < skill_md[0].count("/"):
                skill_md = (name, info)
        if skill_md is None:
            raise SkillImportError("压缩包内未找到 SKILL.md")
        md_name, md_info = skill_md
        root_dir = md_name.rsplit("/", 1)[0] if "/" in md_name else ""
        prefix = (root_dir + "/") if root_dir else ""
        try:
            md_bytes = zf.read(md_info)
        except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
            raise SkillImportError(f"读取 SKILL.md 失败: {exc}") from exc
        if len(md_bytes) > MAX_FILE_BYTES:
            raise SkillImportError("SKILL.md 过大")
        md_text = _decode_text(md_bytes)
        fm_name, fm_desc, fm_body = parse_frontmatter(md_text, "")
        derived = fm_name or (root_dir.rsplit("/", 1)[-1] if root_dir else "") or fallback_name
        name = sanitize_skill_name(derived)
        if not name:
            raise SkillImportError(f"无法确定技能名称（frontmatter name={fm_name!r}），请重命名后重试")
        _check_name_conflict(root, name, builtin_roots, overwrite)

        selected = []
        total = 0
        for ename, info in entries:
            if prefix and not ename.startswith(prefix):
                continue
            rel = ename[len(prefix):] if prefix else ename
            if not rel:
                continue
            rel = _safe_rel(rel)
            if len(selected) >= MAX_ENTRIES:
                raise SkillImportError("压缩包文件过多（上限 300 个）")
            if info.file_size > MAX_FILE_BYTES:
                raise SkillImportError(f"文件过大: {rel}")
            total += info.file_size
            if total > MAX_TOTAL_BYTES:
                raise SkillImportError("压缩包解压后过大（上限 10MB）")
            selected.append((rel, info))
        if not any(rel == "SKILL.md" for rel, _ in selected):
            raise SkillImportError("解压后缺少 SKILL.md")

        root.mkdir(parents=True, exist_ok=True)
        tmp = Path(tempfile.mkdtemp(dir=root, prefix=".import-"))
        target = root / name
        existed = target.exists()
        try:
            for rel, info in selected:
                dst = tmp / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                try:
                    with zf.open(info) as src, open(dst, "wb") as out:
                        shutil.copyfileobj(src, out, length=64 * 1024)
                except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
                    raise SkillImportError(f"解压失败（{rel}）: {exc}") from exc
            _write_user_marker(tmp)
            if existed:
                shutil.rmtree(target)
            tmp.rename(target)
        except Exception:
            shutil.rmtree(tmp, ignore_errors=True)
            raise
        return {"name": name, "files": len(selected),
                "description": fm_desc or _derive_description(fm_body),
                "overwritten": existed}


def import_markdown(filename: str, data: bytes, root: Path, builtin_roots: list[Path],
                    overwrite: bool = False) -> dict:
    """从单个 Markdown 文件安装技能（frontmatter name/description 优先）。"""
    if len(data) > MAX_FILE_BYTES:
        raise SkillImportError("文件过大（上限 2MB）")
    text = _decode_text(data)
    if not text.strip():
        raise SkillImportError("文件内容为空")
    stem = Path(str(filename or "skill.md").replace("\\", "/")).stem
    fm_name, fm_desc, body = parse_frontmatter(text, "")
    name = sanitize_skill_name(fm_name or stem)
    if not name:
        raise SkillImportError(f"无法确定技能名称（frontmatter name={fm_name!r}），请重命名文件后重试")
    _check_name_conflict(root, name, builtin_roots, overwrite)
    description = " ".join((fm_desc or _derive_description(body)).split()).strip()
    if not description:
        description = f"导入的技能：{name}"
    has_frontmatter = text.lstrip().startswith("---")
    if has_frontmatter:
        content = text
    else:
        content = (
            "---\n"
            f"name: {name}\n"
            f"description: {json.dumps(description, ensure_ascii=False)}\n"
            "---\n\n"
            f"{body.strip()}\n"
        )
    root.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(dir=root, prefix=".import-"))
    try:
        (tmp / "SKILL.md").write_text(content, encoding="utf-8")
        _write_user_marker(tmp)
        target = root / name
        existed = target.exists()
        if existed:
            shutil.rmtree(target)
        tmp.rename(target)
    except Exception:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return {"name": name, "files": 1, "description": description[:220],
            "overwritten": bool(existed)}
