"""人在环路（steer）：operator 跑动中转向——队列存 context，worker/planner 消费注入。

ARTEX mainagent 对话引导的 Camty 落地：不阻塞引擎，operator 随时注入指令，
LLM worker 下一轮消息携带；消费即标记（断点续跑不重复注入）。
面板入口：POST /api/engagements/{name}/steer {"message": "..."}

跨进程可见性（BUG-24 修复，第十六轮实录）：引擎进程只在启动时加载 context，
外部操作员脚本的 steer() 写进 state.db 后对运行中引擎的内存态不可见
（S-001 注入后引擎全程未消费）。steer() 与 take_pending() 均先从 db 重读，
注入与消费双向即插即见。
"""

from __future__ import annotations

import time


def _refresh(eng) -> list[dict]:
    """从 state.db 重读 steer_notes 合并进内存态。db 异常时退回内存态。

    末尾 setdefault 保证返回的列表挂在 eng.context 上——`get(...) or []`
    会返回游离列表，append 后不随 save_state 落库。
    """
    try:
        fresh = eng.db.load_context().get("steer_notes")
    except Exception:  # noqa: BLE001 - db 异常不阻断交战，退回内存态
        fresh = None
    if isinstance(fresh, list):
        eng.context["steer_notes"] = fresh
    return eng.context.setdefault("steer_notes", [])


def steer(eng, message: str) -> dict:
    """operator 注入转向指令（审计留痕）。先重读 db 防跨进程 ID 撞号。"""
    notes = _refresh(eng)
    note = {"id": f"S-{len(notes) + 1:03d}", "message": message,
            "ts": time.strftime("%Y-%m-%d %H:%M:%S"), "consumed": False}
    notes.append(note)
    eng.save_state()
    eng.audit.record("operator-steer", {"id": note["id"], "message": message[:200]},
                     ok=True, note="人在环路转向")
    return note


def take_pending(eng, limit: int = 5) -> list[dict]:
    """取未消费转向指令并标记消费。返回空列表表示无指令。"""
    notes = _refresh(eng)
    pending = [n for n in notes if not n.get("consumed")]
    taken = pending[:limit]
    if not taken:
        return []
    consumed_ids = {n["id"] for n in taken}
    for n in notes:
        if n["id"] in consumed_ids:
            n["consumed"] = True
    eng.save_state()
    return taken


def as_prompt(notes: list[dict]) -> str:
    """转向指令 → prompt 片段。"""
    if not notes:
        return ""
    lines = [f"operator 转向指令（{n['id']}，{n['ts']}）：{n['message']}" for n in notes]
    return "【operator 转向指令——优先级高于当前意图，按其调整方向】\n" + "\n".join(lines)


def pending_summary(eng) -> list[dict]:
    """面板用：未消费指令列表（db 直读，跨进程一致）。"""
    return [n for n in _refresh(eng) if not n.get("consumed")]
