"""Agent 目录（ARTEX agents 语义）：内置 planner/worker/retester/goals/chat 的提示词与开关。

内置定义在代码里（不可删除），平台库保存覆盖（自定义 agent、提示词覆盖、启停、
config 覆盖）。引擎读取覆盖后注入提示词与运行参数：
- planner 提示词覆盖 → engine._llm_plan 的 system
- worker 提示词覆盖 → engine._llm_worker 的 system
- retester 提示词覆盖 → retester.RETESTER_SYSTEM
- goals 提示词覆盖 → goals.GOALS_SYSTEM
"""

from __future__ import annotations

BUILTIN_AGENTS: list[dict] = [
    {"key": "planner", "name": "规划", "description": "读取态势、判定目标，维护攻击链 todolist 并派发意图。",
     "role": "engine"},
    {"key": "worker", "name": "执行", "description": "领取一条意图执行工具调用，把证据写回台账后停止。",
     "role": "engine"},
    {"key": "retester", "name": "复测", "description": "独立会话验证已登记漏洞的当前状态（reproduced/fixed/inconclusive）。",
     "role": "engine"},
    {"key": "goals", "name": "目标拆解", "description": "把自然语言任务描述拆解为交战配置（目标资产/约束/子目标）。",
     "role": "cli"},
    {"key": "chat", "name": "对话助手", "description": "自由对话助手：基于交战态势快照回答问题与讨论思路。",
     "role": "panel"},
]


def builtin_map() -> dict[str, dict]:
    return {a["key"]: dict(a) for a in BUILTIN_AGENTS}


def list_agents(store) -> list[dict]:
    """内置 + 平台库覆盖/自定义 agent 合并视图。"""
    out: dict[str, dict] = {}
    for a in BUILTIN_AGENTS:
        out[a["key"]] = {**a, "builtin": True, "enabled": True, "config": {},
                         "prompt_override": False, "prompt": None, "updated_ts": ""}
    overrides = store.agent_overrides() if store is not None else {}
    for key, ov in overrides.items():
        base = out.get(key)
        if base is not None:
            base.update({
                "name": ov.get("name") or base["name"],
                "description": ov.get("description") or base["description"],
                "enabled": ov.get("enabled", True),
                "config": ov.get("config") or {},
                "prompt": ov.get("prompt"),
                "prompt_override": bool(ov.get("prompt")),
                "updated_ts": ov.get("updated_ts", ""),
            })
        else:
            out[key] = {"key": key, "name": ov.get("name") or key,
                        "description": ov.get("description") or "",
                        "role": "custom", "builtin": False,
                        "enabled": ov.get("enabled", True),
                        "config": ov.get("config") or {},
                        "prompt": ov.get("prompt"),
                        "prompt_override": bool(ov.get("prompt")),
                        "updated_ts": ov.get("updated_ts", "")}
    return list(out.values())


def effective_prompt(key: str, default: str) -> str:
    """读取 agent 提示词覆盖；无覆盖返回 default。"""
    try:
        from camty import platform

        override = platform.agent_prompt_override(key, "prompt")
        return override if override else default
    except Exception:  # noqa: BLE001 - 读取覆盖失败按默认提示词
        return default


def effective_config(key: str, default: dict | None = None) -> dict:
    """读取 agent 配置覆盖（与默认合并）。"""
    out = dict(default or {})
    try:
        from camty import platform

        cfg = platform.agent_config(key)
        if isinstance(cfg, dict):
            out.update(cfg)
    except Exception:  # noqa: BLE001
        pass
    return out
