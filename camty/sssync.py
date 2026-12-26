"""ScopeSentry 资产同步（面板资产同步页）：状态/数据源配置/项目/任务/同步入库。

数据源配置存在平台库 settings（key=scopesentry），字段：
  url / api_key / enabled / page_size / max_per_type
同步走 ScopeSentry 的 REST API（与 adapters/scopesentry_sync.py 同一预设端点）。
"""

from __future__ import annotations

import json
import urllib.parse
import urllib.request

from camty.adapters.scopesentry_sync import PRESETS

SETTING_KEY = "scopesentry"
DEFAULT_TYPES = ["subdomain", "ip", "port", "url"]
MAX_PER_TYPE = 5000


def _fetch(url: str, token: str = "", timeout: float = 30.0) -> tuple[int, str]:
    headers = {"Authorization": token, "Content-Type": "application/json"}
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace") if exc.fp else ""
        return exc.code, body
    except Exception as exc:  # noqa: BLE001
        return 0, str(exc)


def get_config(store) -> dict:
    cfg = store.get_setting(SETTING_KEY, None) if store is not None else None
    if not isinstance(cfg, dict):
        cfg = {}
    return {
        "url": str(cfg.get("url", "") or "").strip().rstrip("/"),
        "api_key": str(cfg.get("api_key", "") or ""),
        "enabled": bool(cfg.get("enabled", True)),
        "page_size": int(cfg.get("page_size", 100) or 100),
        "max_per_type": int(cfg.get("max_per_type", 500) or 500),
    }


def save_config(store, url: str, api_key: str, enabled: bool = True,
                page_size: int = 100, max_per_type: int = 500) -> dict:
    cfg = {"url": (url or "").strip().rstrip("/"), "api_key": (api_key or "").strip(),
           "enabled": bool(enabled), "page_size": int(page_size or 100),
           "max_per_type": int(max_per_type or 500)}
    store.set_setting(SETTING_KEY, cfg)
    return get_config(store)


def status(store) -> dict:
    cfg = get_config(store)
    configured = bool(cfg["url"] and cfg["api_key"])
    reachable = False
    if configured and cfg["enabled"]:
        code, _ = _fetch(f"{cfg['url']}/api/asset/domain/list?page=1&size=1", cfg["api_key"], 8)
        reachable = code in (200, 401, 403)
    return {"exists": bool(cfg["url"]), "configured": configured,
            "enabled": cfg["enabled"], "reachable": reachable,
            "url": cfg["url"], "page_size": cfg["page_size"],
            "max_per_type": cfg["max_per_type"],
            "asset_types": list(PRESETS)}


def _api_json(url: str, token: str) -> tuple[object | None, str]:
    code, text = _fetch(url, token)
    if code == 0:
        return None, f"请求失败：{text[:160]}"
    if code != 200:
        return None, f"HTTP {code}: {text[:160]}"
    try:
        return json.loads(text), ""
    except json.JSONDecodeError:
        return None, "响应不是有效 JSON"


def list_projects(store) -> dict:
    cfg = get_config(store)
    if not cfg["url"] or not cfg["api_key"]:
        return {"items": [], "error": "尚未配置 ScopeSentry 数据源"}
    data, err = _api_json(f"{cfg['url']}/api/project/list?page=1&size=200", cfg["api_key"])
    if err:
        return {"items": [], "error": err}
    payload = data.get("data", data) if isinstance(data, dict) else data
    items = payload.get("items") if isinstance(payload, dict) else payload
    if not isinstance(items, list):
        return {"items": [], "error": "响应格式非预期列表"}
    out = []
    for it in items[:200]:
        if isinstance(it, dict):
            out.append({"id": str(it.get("id") or it.get("_id") or it.get("name") or ""),
                        "name": str(it.get("name") or ""),
                        "target": str(it.get("target") or "")[:300]})
    return {"items": out, "error": ""}


def list_tasks(store) -> dict:
    cfg = get_config(store)
    if not cfg["url"] or not cfg["api_key"]:
        return {"items": [], "error": "尚未配置 ScopeSentry 数据源"}
    data, err = _api_json(f"{cfg['url']}/api/task/list?page=1&size=200", cfg["api_key"])
    if err:
        return {"items": [], "error": err}
    payload = data.get("data", data) if isinstance(data, dict) else data
    items = payload.get("items") if isinstance(payload, dict) else payload
    if not isinstance(items, list):
        return {"items": [], "error": "响应格式非预期列表"}
    out = []
    for it in items[:200]:
        if isinstance(it, dict):
            out.append({"id": str(it.get("id") or it.get("name") or ""),
                        "name": str(it.get("name") or ""),
                        "target": str(it.get("target") or "")[:300]})
    return {"items": out, "error": ""}


def run_sync(store, eng, dimension: str, targets: list[str],
             asset_types: list[str] | None = None, page_size: int | None = None) -> dict:
    """从 ScopeSentry 同步资产并入给定交战的资产图。"""
    cfg = get_config(store)
    if not cfg["url"] or not cfg["api_key"]:
        return {"ok": False, "error": "尚未配置 ScopeSentry 数据源", "synced": {}}
    if dimension not in ("project", "task"):
        return {"ok": False, "error": "dimension 必须是 project 或 task", "synced": {}}
    targets = [str(t) for t in (targets or []) if str(t).strip()]
    if not targets:
        return {"ok": False, "error": "targets 不能为空", "synced": {}}
    types = [t for t in (asset_types or DEFAULT_TYPES) if t in PRESETS]
    if not types:
        return {"ok": False, "error": "没有有效的资产类型", "synced": {}}
    size = int(page_size or cfg["page_size"] or 100)
    cap = min(int(cfg["max_per_type"] or 500), MAX_PER_TYPE)
    synced: dict[str, int] = {t: 0 for t in types}
    warnings: list[str] = []
    errors: list[str] = []
    for target in targets:
        for atype in types:
            path, kind, field = PRESETS[atype]
            fetched = 0
            page = 1
            while fetched < cap:
                qs = urllib.parse.urlencode({"page": page, "size": size})
                data, err = _api_json(f"{cfg['url']}{path}?{qs}", cfg["api_key"])
                if err:
                    errors.append(f"{atype}({target}): {err}")
                    break
                payload = data.get("data", data) if isinstance(data, dict) else data
                items = payload.get("items") if isinstance(payload, dict) else payload
                if not isinstance(items, list):
                    errors.append(f"{atype}({target}): 响应格式非预期列表")
                    break
                if not items:
                    break
                for item in items:
                    if fetched >= cap:
                        break
                    if isinstance(item, dict):
                        value = str(item.get(field) or item.get("value") or "").strip()
                    else:
                        value = str(item).strip()
                    if value:
                        try:
                            eng.assets.upsert(kind, value, source="scopesentry")
                            synced[atype] += 1
                            fetched += 1
                        except ValueError as exc:
                            errors.append(str(exc))
                if len(items) < size or fetched >= cap:
                    if fetched >= cap:
                        warnings.append(f"{atype}({target}) 达到上限 {cap}，已截断")
                    break
                page += 1
    return {"ok": True, "synced": synced, "warnings": warnings, "errors": errors,
            "coverage": eng.assets.coverage()}
