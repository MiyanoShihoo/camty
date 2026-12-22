"""证据全文读取适配器：在 evidence 目录内按偏移/长度读取完整证据。"""

from __future__ import annotations

from pathlib import Path

from camty.adapters.base import RunContext, ToolAdapter, ToolResult

MAX_LIMIT = 200000
DEFAULT_LIMIT = 8000  # 与 runner 单字段收缩上限匹配：默认读取结果不被二次收缩


class EvidenceReadAdapter(ToolAdapter):
    name = "evidence-read"
    description = (
        "按路径读取证据文件全文（支持 offset/limit 分页），"
        "解决工具结果被截断时无法查看完整证据的问题。"
    )

    def available(self) -> bool:
        return True

    def tool_schema(self) -> dict:
        return {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "证据目录内的文件名、相对路径或绝对路径",
                },
                "offset": {"type": "integer", "default": 0, "description": "起始字符偏移"},
                "limit": {
                    "type": "integer",
                    "default": DEFAULT_LIMIT,
                    "maximum": MAX_LIMIT,
                    "description": "最多读取字符数",
                },
            },
            "required": ["path"],
        }

    @staticmethod
    def _error(ctx: RunContext, args: dict, note: str) -> ToolResult:
        ctx.audit.record("evidence-read", args, ok=False, note=note)
        return ToolResult(summary=note, data={"error": note})

    def run(self, args: dict, ctx: RunContext) -> ToolResult:
        raw_path = str(args.get("path", "") or "").strip()
        if not raw_path:
            return self._error(ctx, {"path": raw_path}, "path 为空")
        try:
            offset = max(0, int(args.get("offset", 0) or 0))
            limit = int(args.get("limit", DEFAULT_LIMIT)
                        if args.get("limit") is not None else DEFAULT_LIMIT)
        except (TypeError, ValueError):
            return self._error(ctx, {"path": raw_path}, "offset/limit 非法")
        limit = max(0, min(limit, MAX_LIMIT))

        base = ctx.evidence_dir.resolve()
        raw = Path(raw_path)
        candidates = [raw] if raw.is_absolute() else [base / raw, Path.cwd() / raw]
        in_bounds: list[Path] = []
        for cand in candidates:
            resolved = cand.resolve()
            try:
                resolved.relative_to(base)
            except ValueError:
                continue
            if resolved not in in_bounds:
                in_bounds.append(resolved)
        if not in_bounds:
            return self._error(
                ctx,
                {"path": raw_path},
                f"路径越界，拒绝读取证据目录外文件: {raw_path}",
            )
        resolved = next((p for p in in_bounds if p.is_file()), None)
        if resolved is None:
            return self._error(ctx, {"path": raw_path}, f"证据文件不存在或不是普通文件: {raw_path}")

        try:
            text = resolved.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return self._error(ctx, {"path": raw_path}, f"读取失败: {exc}")

        total = len(text)
        chunk = text[offset:offset + limit]
        truncated = (offset + len(chunk)) < total
        ctx.audit.record(
            "evidence-read",
            {"path": str(resolved), "offset": offset, "limit": limit},
            ok=True,
            note=f"{len(chunk)}/{total} chars",
        )
        return ToolResult(
            summary=(
                f"读取 {resolved.name} 字符 {offset}-{offset + len(chunk)}/{total}"
                f"（{'有剩余' if truncated else '已到末尾'}）"
            ),
            data={
                "path": str(resolved),
                "offset": offset,
                "limit": limit,
                "total_chars": total,
                "truncated": truncated,
                "text": chunk,
            },
        )
