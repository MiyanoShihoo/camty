"""IM 推送：新发现推送到 webhook/飞书/钉钉/企微/Telegram。

两处渠道来源：
- 交战 YAML `notify:` 段（旧路径，保持兼容）
- 平台库 notification_channels 表（控制台「通知推送」页维护：多实例 + 过滤 + 启停）
推失败不抛错（打印 + 返回 False），交战主流程不受影响；平台渠道投递记录写入
notification_deliveries 供「投递记录」页查看/重试。
"""

from __future__ import annotations

import json
import time
import urllib.parse
import urllib.request

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _rank(severity: str) -> int:
    return SEVERITY_RANK.get(str(severity).lower(), 4)


def _format_text(eng_name: str, findings: list[dict]) -> str:
    lines = [f"[Camty] 交战 {eng_name} 新发现 {len(findings)} 项："]
    for f in findings[:20]:
        chain = f" ← {','.join(f.get('derived_from') or [])}" if f.get("derived_from") else ""
        lines.append(
            f"[{f.get('severity', 'info').upper()}] {f.get('target', '')} "
            f"{f.get('detail', '')}{chain}"
            f"{'（已验证）' if f.get('verified') else ''}"
        )
    return "\n".join(lines)


def _payload(channel: str, text: str) -> tuple[str, dict] | None:
    """返回 (url, json_body)；GET 型（telegram）返回 (url, {})。"""
    if channel == "feishu":
        return None, {"msg_type": "text", "content": {"text": text}}
    if channel == "dingtalk":
        return None, {"msgtype": "text", "text": {"content": text}}
    if channel == "wecom":
        return None, {"msgtype": "text", "text": {"content": text}}
    if channel == "telegram":
        return text, {}
    return None, None  # webhook：POST 纯文本


def send_channel(channel: dict, text: str) -> tuple[bool, str]:
    """发送一条文本到单个渠道（dict: type/url/chat_id）。返回 (ok, 说明)。"""
    ctype = str(channel.get("type", "webhook")).lower()
    url = str(channel.get("url", "")).strip()
    if not url:
        return False, "缺 url"
    try:
        if ctype == "telegram":
            query = urllib.parse.urlencode({"chat_id": channel.get("chat_id", ""), "text": text})
            req = urllib.request.Request(f"{url}?{query}")
            with urllib.request.urlopen(req, timeout=10) as resp:
                resp.read()
        else:
            _, body = _payload(ctype, text)
            data = json.dumps(body if body is not None else text, ensure_ascii=False).encode("utf-8")
            headers = {"Content-Type": "application/json" if body is not None
                       else "text/plain; charset=utf-8"}
            req = urllib.request.Request(url, data=data, headers=headers)
            with urllib.request.urlopen(req, timeout=10) as resp:
                resp.read()
        return True, "ok"
    except Exception as exc:  # noqa: BLE001 - 推送失败不拖垮交战
        return False, str(exc)[:200]


def _platform_channels(eng_name: str) -> list[dict]:
    """平台库中启用的通知渠道（按交战过滤：engagement 为空或匹配当前交战）。"""
    try:
        from camty import platform

        store = platform.existing_store()
        if store is None:
            return []
        try:
            out = []
            for ch in store.notify_channels():
                if not ch.get("enabled", True):
                    continue
                target = str(ch.get("engagement", "") or "").strip()
                if target and target != eng_name:
                    continue
                out.append(ch)
            return out
        finally:
            store.close()
    except Exception:  # noqa: BLE001 - 读平台渠道失败按无渠道处理
        return []


def _record_delivery(channel: dict, ok: bool, status: str, error: str, text: str) -> None:
    try:
        from camty import platform

        store = platform.existing_store() or platform.PlatformStore()
        try:
            store.add_delivery(channel.get("id"), str(channel.get("name", "")),
                               str(channel.get("type", "")), ok, status, error, text)
        finally:
            store.close()
    except Exception:  # noqa: BLE001 - 投递记录失败不影响推送
        pass


def _event_matches(channel: dict, event: str) -> bool:
    events = channel.get("events")
    if not events:
        return True
    return event in events


def push_findings(eng, findings: list[dict], event: str = "finding") -> list[tuple[str, bool, str]]:
    """按交战 YAML notify 段 + 平台渠道推送。返回 [(渠道, 是否成功, 说明)]。"""
    channels: list[dict] = []
    for ch in (eng.cfg.get("notify") or []):
        channels.append({"type": str(ch.get("type", "webhook")).lower(),
                         "url": str(ch.get("url", "")).strip(),
                         "chat_id": ch.get("chat_id", ""),
                         "min_severity": ch.get("min_severity", "high"),
                         "_from": "yaml"})
    for ch in _platform_channels(getattr(eng, "name", "")):
        if _event_matches(ch, event):
            channels.append({**ch, "_from": "platform"})
    if not channels or not findings:
        return []
    results = []
    for ch in channels:
        ctype = ch["type"]
        url = ch["url"]
        if not url:
            results.append((ctype, False, "缺 url"))
            continue
        min_rank = _rank(ch.get("min_severity", "high"))
        selected = [f for f in findings if _rank(f.get("severity", "info")) <= min_rank]
        if not selected:
            results.append((ctype, True, "无满足严重度的新发现"))
            continue
        text = _format_text(eng.name, selected)
        ok, msg = send_channel(ch, text)
        results.append((ctype, ok, f"推送 {len(selected)} 项" if ok else msg))
        if ok:
            print(f"[notify] {ctype}: 已推送 {len(selected)} 项发现")
        else:
            print(f"[notify] {ctype}: 推送失败 {msg}")
        if ch.get("_from") == "platform":
            _record_delivery(ch, ok, f"推送 {len(selected)} 项" if ok else "失败", msg, text)
    return results


def send_event(eng, event: str, text: str) -> list[tuple[str, bool, str]]:
    """向平台渠道发送任意事件消息（如 engine_done / retest_done）。"""
    results = []
    for ch in _platform_channels(getattr(eng, "name", "")):
        if not _event_matches(ch, event):
            continue
        ok, msg = send_channel(ch, text)
        results.append((ch["type"], ok, "ok" if ok else msg))
        _record_delivery(ch, ok, "ok" if ok else "失败", msg, text)
    return results


def test_channel(channel: dict) -> tuple[bool, str]:
    """测试渠道连通性（发送一条测试消息）。"""
    ok, msg = send_channel(channel, f"[Camty] 通知渠道测试 {time.strftime('%Y-%m-%d %H:%M:%S')}")
    if channel.get("id"):
        _record_delivery(channel, ok, "测试成功" if ok else "测试失败", msg,
                         "[测试消息]")
    return ok, msg
