"""自由对话（ARTEX chat 语义）：多会话、可带交战态势快照上下文、可调用平台工具。

与「侧问」的区别：侧问是交战内的只读快照单次问答；自由对话是独立的多轮会话，
可附带当前交战态势（台账/资产/todolist/黑板）作为上下文，回答保存到平台库。
"""

from __future__ import annotations

import json

from camty.llm.router import ROLE_DECIDE, LLMRouter

CHAT_SYSTEM = """你是 Camty 红队交战工作台的对话助手，operator 正在与你多轮对话。

你可以：
- 回答关于当前交战态势（台账、资产、todolist、黑板、最近执行过程）的问题
- 讨论测试思路、解释工具输出、梳理发现
- 在 operator 要求时给出可执行的下一步建议

约束：
- 只依据对话上下文与提供的态势快照作答；快照里没有的信息如实说明，不臆测
- 不声称已经执行任何操作（你只有对话能力，不直接调用工具）
- 简洁中文，条理清晰

{context}"""


def _snapshot(eng) -> str:
    if eng is None:
        return "当前没有选中交战（无态势上下文）。"
    from camty.agent.blackboard import Blackboard, ledger_digest
    from camty.agent.explore import Todolist

    parts = [f"当前交战: {eng.name}",
             f"台账:\n{ledger_digest(eng)}",
             f"todolist:\n{Todolist(eng).summary()[:800]}",
             f"资产覆盖: {eng.assets.summary()}"]
    blackboard = Blackboard(eng).summary()
    if blackboard:
        parts.append(blackboard)
    traces = eng.db.load_activity(limit=12)
    if traces:
        lines = [f"[{t['ts']}] {t.get('node_id') or ''} {t['tool']}: "
                 f"{(t.get('result_digest') or '')[:140]}" for t in traces]
        parts.append("最近执行过程:\n" + "\n".join(reversed(lines)))
    return "\n\n".join(parts)


def reply(router: LLMRouter, history: list[dict], question: str, eng=None,
          timeout: float = 180.0) -> str:
    """生成一轮对话回复。history 为 [{role, content}]（不含 system）。"""
    messages = [{"role": "system", "content": CHAT_SYSTEM.format(context=_snapshot(eng))}]
    for m in history[-20:]:
        role = m.get("role")
        if role in ("user", "assistant") and m.get("content"):
            messages.append({"role": role, "content": str(m["content"])[:8000]})
    messages.append({"role": "user", "content": question})
    resp = router.chat(ROLE_DECIDE, messages, None, timeout=timeout)
    return (resp.get("content") or "").strip()
