"""资产拦截（ARTEX asset_intercept 语义）：按目标资产（域名/IP/URL/CIDR）黑名单拦截。

与工具拦截规则（guardrail.rules，匹配适配器参数）不同，这里匹配的是**目标资产本身**：
全局规则恒为拦截；任务级规则带 action=block/allow，任务级 allow 优先于拦截。
规则持久在平台库（camty.platform），由 Scope.require 统一强制执行。
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

KINDS = (
    "exact_domain", "exact_ip", "exact_url",
    "fuzzy_domain", "fuzzy_ip", "fuzzy_url", "cidr",
)
KIND_LABELS = {
    "exact_domain": "域名(全等)",
    "exact_ip": "IP(全等)",
    "exact_url": "URL(全等)",
    "fuzzy_domain": "域名(模糊)",
    "fuzzy_ip": "IP(模糊)",
    "fuzzy_url": "URL(模糊)",
    "cidr": "CIDR 网段",
}


def _candidates(raw: str) -> tuple[list[str], list[str], list[str]]:
    """从目标串提取 域名 / IP / URL 候选。"""
    text = str(raw or "").strip()
    if not text:
        return [], [], []
    domains, ips, urls = [], [], []
    urls.append(text)
    try:
        parts = urlsplit(text if "://" in text else "//" + text)
        host = (parts.hostname or "").lower().rstrip(".")
    except ValueError:
        host = ""
    if host:
        try:
            ipaddress.ip_address(host)
            ips.append(host)
        except ValueError:
            domains.append(host)
    return domains, ips, urls


def match_one(rule: dict, domains: list[str], ips: list[str], urls: list[str]) -> str | None:
    """单条规则是否命中，返回命中的具体值。"""
    kind = str(rule.get("kind", ""))
    pattern = str(rule.get("pattern", "")).strip()
    if not pattern:
        return None
    if kind == "exact_domain":
        for d in domains:
            if d.lower() == pattern.lower():
                return d
    elif kind == "exact_ip":
        for ip in ips:
            if ip == pattern:
                return ip
    elif kind == "exact_url":
        for u in urls:
            if u == pattern:
                return u
    elif kind == "fuzzy_domain":
        lp = pattern.lower()
        for d in domains:
            if lp in d.lower():
                return d
    elif kind == "fuzzy_ip":
        for ip in ips:
            if pattern in ip:
                return ip
    elif kind == "fuzzy_url":
        lp = pattern.lower()
        for u in urls:
            if lp in u.lower():
                return u
    elif kind == "cidr":
        try:
            net = ipaddress.ip_network(pattern, strict=False)
        except ValueError:
            return None
        for ip in ips:
            try:
                if ipaddress.ip_address(ip) in net:
                    return ip
            except ValueError:
                continue
    return None


def reason(rule: dict, matched: str) -> str:
    label = KIND_LABELS.get(str(rule.get("kind", "")), str(rule.get("kind", "")))
    note = str(rule.get("note", "") or "").strip()
    out = f"命中资产拦截规则 [{label}: {rule.get('pattern', '')}]"
    if matched and matched != rule.get("pattern"):
        out += f"（匹配 {matched}）"
    if note:
        out += f"（{note}）"
    return out


def check(rules: list[dict], raw_target: str) -> tuple[dict, str] | None:
    """按顺序评估规则。返回 (命中规则, 原因) 或 None。

    - 任务级 allow 规则命中 → 返回 None（放行，跳过后续拦截规则）
    - 任一 block/全局规则命中 → 返回 (rule, reason)
    """
    domains, ips, urls = _candidates(raw_target)
    for rule in rules or []:
        if not rule.get("enabled", True):
            continue
        matched = match_one(rule, domains, ips, urls)
        if matched is None:
            continue
        action = str(rule.get("action", "block") or "block").lower()
        if action == "allow":
            return None
        return rule, reason(rule, matched)
    return None


def load_rules(engagement: str | None = None) -> list[dict]:
    """加载生效规则：任务级规则在前（allow 可豁免），全局规则在后。"""
    try:
        from camty import platform

        store = platform.existing_store()
        if store is None:
            return []
        try:
            rules: list[dict] = []
            if engagement:
                rules.extend(store.task_intercept_rules(engagement))
            rules.extend(store.asset_rules())
            return rules
        finally:
            store.close()
    except Exception:  # noqa: BLE001 - 读取失败不阻断（无规则=不拦截）
        return []
