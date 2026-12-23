"""动作规则门：内置破坏性规则 deny + 交战配置扩展规则。

ARTEX 拦截审批思路的确定性落地：序列化参数过规则匹配，命中 deny 直接拒绝
（审计留痕），不做模糊判断。规则域 applies 指定适用的适配器名列表。
"""

from __future__ import annotations

import json
import re

BUILTIN_RULES: list[dict] = [
    {
        "id": "http-delete-path",
        "description": "删除类接口路径（GET/POST 也能触发真实删除）",
        "applies": ("browser-action", "browser-visit", "c2-task", "inj-probe",
                     "dir-scan", "sqli-exploit", "sqli-blind-extract", "lateral-move"),
        "pattern": r"/(delete|del|remove|unlink|erase|destroy|wipe|purge)(?=[/?&=._\"'-]|$)",
        "flags": re.I,
    },
    {
        "id": "sql-destructive",
        "description": "SQL 破坏性语句（DROP/TRUNCATE/DELETE FROM）",
        "applies": ("sqli-exploit", "sqli-blind-extract", "inj-probe", "browser-action",
                     "c2-task", "lateral-move"),
        "pattern": r"\b(drop\s+(table|database|schema)|truncate\s+table|delete\s+from)\b",
        "flags": re.I,
    },
    {
        "id": "shell-destructive",
        "description": "破坏性 shell 命令（rm -rf / mkfs / format / fork 炸弹）",
        "applies": ("c2-task", "lateral-move"),
        "pattern": r"(rm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)|mkfs(\.\w+)?\b|shutdown\s+/s|format\s+[a-z]:|:\(\)\{.*\};:)",
        "flags": re.I,
    },
    {
        "id": "cloud-metadata-ssrf",
        "description": "云元数据端点（SSRF 打实例凭据）",
        "applies": ("browser-visit", "browser-action", "js-recon", "inj-probe", "httpx"),
        "pattern": r"(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)",
        "flags": 0,
    },
]


def active_rules(cfg: dict) -> list[dict]:
    """内置规则 - 交战禁用项 + 交战扩展规则。"""
    rules_cfg = cfg.get("rules", {}) or {}
    disabled = set(rules_cfg.get("disable", []) or [])
    rules = [r for r in BUILTIN_RULES if r["id"] not in disabled]
    for extra in rules_cfg.get("extra", []) or []:
        rules.append({
            "id": extra.get("id", "custom"),
            "description": extra.get("description", ""),
            "applies": tuple(extra.get("applies", [])),
            "pattern": extra["pattern"],
            "flags": re.I if extra.get("ignore_case", True) else 0,
        })
    return rules


_READONLY_BROWSER_ACTIONS = {
    "wait_selector", "wait", "screenshot", "extract_text", "extract_attr", "rect", "eval",
}


def _checkable_text(adapter_name: str, args: dict) -> str:
    """把参数序列化成规则匹配文本。

    browser-action 的只读动作（wait_selector/rect/extract_* /eval）里的 selector
    只是 DOM 查询，不触发请求；`form[action*='delete']` 这类测量选择器不应被
    http-delete-path 规则误杀。其余动作（goto/click/fill）仍按原文匹配。
    """
    if adapter_name == "browser-action" and isinstance(args.get("actions"), list):
        view = dict(args)
        actions = []
        for act in args["actions"]:
            if isinstance(act, dict) and act.get("type") in _READONLY_BROWSER_ACTIONS:
                actions.append({k: v for k, v in act.items()
                                if k not in ("selector", "value", "script")})
            else:
                actions.append(act)
        view["actions"] = actions
        args = view
    try:
        return json.dumps(args, ensure_ascii=False, default=str)
    except TypeError:
        return str(args)


def check_rules(cfg: dict, adapter_name: str, args: dict) -> str | None:
    """命中返回拒绝原因，放行返回 None。"""
    serialized = _checkable_text(adapter_name, args)
    for rule in active_rules(cfg):
        if adapter_name not in rule["applies"]:
            continue
        if re.search(rule["pattern"], serialized, rule.get("flags", 0)):
            return f"[{rule['id']}] {rule['description']}"
    return None
