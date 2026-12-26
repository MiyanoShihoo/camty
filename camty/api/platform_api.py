"""控制台扩展 API（ARTEX 平台能力对齐）：平台级管理 + 引擎控制 + 任务管理。

所有路由在 app.py 末尾通过 register(app, app_mod) 挂载；鉴权沿用 app.py 的
auth_middleware（/api/* 全部 Bearer）。存储使用 camty.platform.PlatformStore。
"""

from __future__ import annotations

import io
import json
import logging
import os
import re
import shutil
import time
import zipfile
from pathlib import Path

from fastapi import HTTPException, Request
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel

from camty import platform
from camty.agents_catalog import BUILTIN_AGENTS, builtin_map

_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_AGENT_KEY_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,40}")


def _store() -> platform.PlatformStore:
    return platform.PlatformStore()


def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


class _Deps:
    """app.py 模块引用（延迟注入，避免循环导入）。"""

    mod = None


def _app_mod():
    if _Deps.mod is None:
        from camty.api import app as app_mod

        _Deps.mod = app_mod
    return _Deps.mod


# ---- 请求模型 ----


class AgentCreateRequest(BaseModel):
    key: str = ""
    name: str = ""
    description: str = ""
    prompt: str = ""
    enabled: bool = True
    config: dict = {}


class AgentPromptRequest(BaseModel):
    prompt: str = ""


class AgentTriggerRequest(BaseModel):
    name: str = ""
    action: str = "chat"
    engagement: str = ""
    prompt: str = ""
    interval_seconds: int = 0
    daily_time: str = ""
    enabled: bool = True


class TriggerPatchRequest(BaseModel):
    name: str | None = None
    action: str | None = None
    engagement: str | None = None
    prompt: str | None = None
    interval_seconds: int | None = None
    daily_time: str | None = None
    enabled: bool | None = None


class MCPRequest(BaseModel):
    name: str = ""
    transport: str = "http"
    url: str = ""
    token: str = ""
    command: str = ""
    args: str = ""
    env: dict = {}
    enabled: bool = True


class NotifyChannelRequest(BaseModel):
    name: str = ""
    type: str = "webhook"
    url: str = ""
    chat_id: str = ""
    min_severity: str = "high"
    events: list[str] = ["finding"]
    engagement: str = ""
    enabled: bool = True


class CategoryRequest(BaseModel):
    name: str = ""


class TemplateRequest(BaseModel):
    name: str = ""
    description: str = ""
    goal: str = ""
    pack: str = "ext-web"
    scope: dict = {}
    constraints: list = []
    category_id: int | None = None


class TaskMetaRequest(BaseModel):
    category_id: int | None = None
    pinned: bool | None = None


class TaskCreateRequest(BaseModel):
    name: str = ""
    template_id: int | None = None
    pack: str = ""
    goal: str = ""
    scope: dict = {}
    constraints: list = []


class ChatMessageRequest(BaseModel):
    content: str = ""
    use_context: bool = True


class ConversationRequest(BaseModel):
    title: str = ""
    engagement: str = ""


class SyncDatasourceRequest(BaseModel):
    url: str = ""
    api_key: str = ""
    enabled: bool = True
    page_size: int = 100
    max_per_type: int = 500


class SyncRunRequest(BaseModel):
    engagement: str = ""
    dimension: str = "project"
    targets: list[str] = []
    asset_types: list[str] = []
    page_size: int = 0


class AssetRuleRequest(BaseModel):
    kind: str = "fuzzy_domain"
    pattern: str = ""
    note: str = ""
    enabled: bool = True


class TaskRuleRequest(BaseModel):
    kind: str = "fuzzy_domain"
    pattern: str = ""
    note: str = ""
    action: str = "block"
    enabled: bool = True


class PendingDecisionRequest(BaseModel):
    approve: bool = False
    reason: str = ""


class EngineControlRequest(BaseModel):
    action: str = "stop"


class SettingRequest(BaseModel):
    key: str = ""
    value: object = None


class GoalRequest(BaseModel):
    text: str = ""
    done_when: str = ""


class GoalPatchRequest(BaseModel):
    text: str = ""
    done_when: str = ""


class ConstraintRequest(BaseModel):
    type: str = "deny"
    rule: str = ""


class FindingPatchRequest(BaseModel):
    severity: str | None = None
    disposal: str | None = None
    verified: bool | None = None
    detail: str | None = None


class RecordingRequest(BaseModel):
    enabled: bool = True


def register(app, app_mod) -> None:
    _Deps.mod = app_mod

    # ================= 平台：Agent =================

    @app.get("/api/platform/agents")
    def platform_agents():
        store = _store()
        try:
            items = []
            for a in _agent_list(store):
                item = dict(a)
                item.pop("prompt", None) if not item.get("prompt_override") else None
                item["trigger_count"] = len(store.triggers(a["key"]))
                items.append(item)
            return {"agents": items, "total": len(items)}
        finally:
            store.close()

    def _agent_list(store):
        from camty.agents_catalog import list_agents

        return list_agents(store)

    @app.post("/api/platform/agents")
    def platform_agent_create(req: AgentCreateRequest):
        key = (req.key or "").strip()
        if not key or not _AGENT_KEY_RE.fullmatch(key):
            raise HTTPException(400, "Agent key 仅允许字母/数字/._-（以字母或数字开头，最长 41）")
        if key in builtin_map():
            raise HTTPException(409, f"已存在同名内置 Agent: {key}")
        name = (req.name or "").strip() or key
        store = _store()
        try:
            if key in store.agent_overrides():
                raise HTTPException(409, f"Agent 已存在: {key}")
            store.save_agent(key, name=name, description=(req.description or "").strip()[:400],
                             enabled=bool(req.enabled), prompt=(req.prompt or "").strip() or None,
                             wrapup=None, config=req.config or {})
            if (req.prompt or "").strip():
                store.add_agent_version(key, req.prompt.strip())
            return {"status": "created", "key": key}
        finally:
            store.close()

    @app.get("/api/platform/agents/{key}")
    def platform_agent_detail(key: str):
        store = _store()
        try:
            items = _agent_list(store)
            item = next((a for a in items if a["key"] == key), None)
            if item is None:
                raise HTTPException(404, f"Agent 不存在: {key}")
            from camty import agents_catalog

            defaults = {
                "planner": _default_planner_prompt(),
                "worker": _default_worker_prompt(),
                "retester": _default_retester_prompt(),
                "goals": _default_goals_prompt(),
                "chat": _default_chat_prompt(),
            }
            out = dict(item)
            out["default_prompt"] = defaults.get(key, "")
            out["prompt"] = item.get("prompt") or out["default_prompt"]
            out["versions"] = store.agent_versions(key)
            out["triggers"] = store.triggers(key)
            return out
        finally:
            store.close()

    @app.put("/api/platform/agents/{key}/prompt")
    def platform_agent_prompt(key: str, req: AgentPromptRequest):
        prompt = (req.prompt or "").strip()
        store = _store()
        try:
            items = _agent_list(store)
            item = next((a for a in items if a["key"] == key), None)
            if item is None:
                raise HTTPException(404, f"Agent 不存在: {key}")
            store.save_agent(key, name=item["name"], description=item["description"],
                             enabled=item["enabled"], prompt=prompt or None,
                             wrapup=item.get("wrapup"), config=item.get("config") or {})
            if prompt:
                store.add_agent_version(key, prompt)
            return {"status": "saved", "key": key, "prompt_override": bool(prompt)}
        finally:
            store.close()

    @app.post("/api/platform/agents/{key}/prompt/reset")
    def platform_agent_prompt_reset(key: str):
        store = _store()
        try:
            items = _agent_list(store)
            item = next((a for a in items if a["key"] == key), None)
            if item is None:
                raise HTTPException(404, f"Agent 不存在: {key}")
            store.save_agent(key, name=item["name"], description=item["description"],
                             enabled=item["enabled"], prompt=None,
                             wrapup=item.get("wrapup"), config=item.get("config") or {})
            return {"status": "reset", "key": key}
        finally:
            store.close()

    @app.delete("/api/platform/agents/{key}")
    def platform_agent_delete(key: str):
        if key in builtin_map():
            raise HTTPException(400, "内置 Agent 不可删除")
        store = _store()
        try:
            if key not in store.agent_overrides():
                raise HTTPException(404, f"自定义 Agent 不存在: {key}")
            with store._lock:  # noqa: SLF001 - 同模块管理操作
                store.conn.execute("DELETE FROM agents WHERE key = ?", (key,))
                store.conn.execute("DELETE FROM agent_prompts WHERE agent_key = ?", (key,))
                store.conn.execute("DELETE FROM agent_triggers WHERE agent_key = ?", (key,))
                store.conn.commit()
            return {"status": "deleted", "key": key}
        finally:
            store.close()

    @app.patch("/api/platform/agents/{key}")
    def platform_agent_patch(key: str, req: AgentCreateRequest):
        store = _store()
        try:
            items = _agent_list(store)
            item = next((a for a in items if a["key"] == key), None)
            if item is None:
                raise HTTPException(404, f"Agent 不存在: {key}")
            name = (req.name or "").strip() or item["name"]
            desc = (req.description or "").strip() if req.description else item["description"]
            store.save_agent(key, name=name, description=desc,
                             enabled=bool(req.enabled),
                             prompt=item.get("prompt"), wrapup=item.get("wrapup"),
                             config=req.config if req.config else (item.get("config") or {}))
            return {"status": "saved", "key": key}
        finally:
            store.close()

    @app.get("/api/platform/agents/{key}/triggers")
    def platform_agent_triggers(key: str):
        store = _store()
        try:
            return {"triggers": store.triggers(key)}
        finally:
            store.close()

    @app.post("/api/platform/agents/{key}/triggers")
    def platform_agent_trigger_create(key: str, req: AgentTriggerRequest):
        store = _store()
        try:
            items = _agent_list(store)
            if not any(a["key"] == key for a in items):
                raise HTTPException(404, f"Agent 不存在: {key}")
            data = req.model_dump()
            data["agent_key"] = key
            return store.add_trigger(data)
        finally:
            store.close()

    @app.patch("/api/platform/triggers/{tid}")
    def platform_trigger_patch(tid: int, req: TriggerPatchRequest):
        store = _store()
        try:
            out = store.update_trigger(tid, req.model_dump())
            if out is None:
                raise HTTPException(404, f"触发器不存在: {tid}")
            return out
        finally:
            store.close()

    @app.delete("/api/platform/triggers/{tid}")
    def platform_trigger_delete(tid: int):
        store = _store()
        try:
            if not store.delete_trigger(tid):
                raise HTTPException(404, f"触发器不存在: {tid}")
            return {"status": "deleted", "id": tid}
        finally:
            store.close()

    @app.get("/api/platform/agents/{key}/visibility")
    def platform_agent_visibility(key: str):
        store = _store()
        try:
            mcp = {str(s["id"]): store.is_visible("mcp", str(s["id"]), key)
                   for s in store.mcp_servers()}
            from camty.adapters.skill_lookup import SkillLookupAdapter

            skills = {}
            for root in SkillLookupAdapter()._roots():
                try:
                    for d in root.iterdir():
                        if (d / "SKILL.md").is_file():
                            skills[d.name] = store.is_visible("skill", d.name, key)
                except OSError:
                    continue
            return {"mcp": mcp, "skills": skills}
        finally:
            store.close()

    @app.post("/api/platform/visibility/toggle")
    async def platform_visibility_toggle(req: Request):
        try:
            body = await req.json()
        except Exception:  # noqa: BLE001
            body = {}
        kind = str(body.get("kind", ""))
        ref = str(body.get("ref", ""))
        agent_key = str(body.get("agent_key", ""))
        if kind not in ("mcp", "skill") or not ref or not agent_key:
            raise HTTPException(400, "kind 仅支持 mcp / skill，ref 与 agent_key 必填")
        visible = bool(body.get("visible", True))
        store = _store()
        try:
            store.set_visibility(kind, ref, agent_key, visible)
            return {"ok": True, "kind": kind, "ref": ref, "agent_key": agent_key,
                    "visible": visible}
        finally:
            store.close()

    # ================= 平台：MCP =================

    def _mask_token(tok: str) -> str:
        if not tok:
            return ""
        return tok[:4] + "..." + tok[-4:] if len(tok) > 8 else "****"

    @app.get("/api/platform/mcp")
    def platform_mcp_list():
        store = _store()
        try:
            servers = []
            for s in store.mcp_servers():
                item = dict(s)
                item["token_masked"] = _mask_token(s.get("token", ""))
                item.pop("token", None)
                servers.append(item)
            return {"servers": servers, "total": len(servers)}
        finally:
            store.close()

    @app.post("/api/platform/mcp")
    def platform_mcp_create(req: MCPRequest):
        name = (req.name or "").strip()
        if not name:
            raise HTTPException(400, "name 不能为空")
        transport = (req.transport or "http").lower()
        if transport not in ("http", "stdio", "sse"):
            raise HTTPException(400, "transport 仅支持 http / stdio / sse")
        if transport in ("http", "sse") and not (req.url or "").strip():
            raise HTTPException(400, "http/sse 传输需要填写 url")
        if transport == "stdio" and not (req.command or "").strip():
            raise HTTPException(400, "stdio 传输需要填写 command")
        store = _store()
        try:
            if any(s["name"] == name for s in store.mcp_servers()):
                raise HTTPException(409, f"MCP 服务器已存在: {name}")
            saved = store.save_mcp({**req.model_dump(), "name": name, "transport": transport})
            return {"status": "created", "server": {**saved, "token": "", "token_masked": _mask_token(saved.get("token", ""))}}
        finally:
            store.close()

    @app.put("/api/platform/mcp/{sid}")
    def platform_mcp_update(sid: int, req: MCPRequest):
        store = _store()
        try:
            cur = store.get_mcp(sid)
            if cur is None:
                raise HTTPException(404, f"MCP 服务器不存在: {sid}")
            name = (req.name or "").strip() or cur["name"]
            if name != cur["name"] and any(s["name"] == name for s in store.mcp_servers()):
                raise HTTPException(409, f"MCP 服务器已存在: {name}")
            token = (req.token or "").strip() or cur.get("token", "")
            transport = (req.transport or cur.get("transport", "http")).lower()
            if transport not in ("http", "stdio", "sse"):
                raise HTTPException(400, "transport 仅支持 http / stdio / sse")
            saved = store.save_mcp({
                "name": name, "transport": transport,
                "url": (req.url or "").strip(), "token": token,
                "command": (req.command or "").strip(), "args": req.args or "",
                "env": req.env or cur.get("env") or {}, "enabled": bool(req.enabled),
            }, sid=sid)
            return {"status": "saved", "server": {**saved, "token": "", "token_masked": _mask_token(saved.get("token", ""))}}
        finally:
            store.close()

    @app.delete("/api/platform/mcp/{sid}")
    def platform_mcp_delete(sid: int):
        store = _store()
        try:
            if not store.delete_mcp(sid):
                raise HTTPException(404, f"MCP 服务器不存在: {sid}")
            return {"status": "deleted", "id": sid}
        finally:
            store.close()

    @app.get("/api/platform/mcp/{sid}/tools")
    def platform_mcp_tools(sid: int):
        store = _store()
        try:
            cur = store.get_mcp(sid)
            if cur is None:
                raise HTTPException(404, f"MCP 服务器不存在: {sid}")
            return {"tools": cur.get("tools") or [], "server": cur["name"]}
        finally:
            store.close()

    @app.post("/api/platform/mcp/{sid}/refresh")
    def platform_mcp_refresh(sid: int):
        from camty import mcpbridge

        store = _store()
        try:
            cur = store.get_mcp(sid)
            if cur is None:
                raise HTTPException(404, f"MCP 服务器不存在: {sid}")
            result = mcpbridge.discover(cur)
            if result.get("ok"):
                store.set_mcp_tools(sid, result.get("tools") or [])
            return {"ok": bool(result.get("ok")), "error": result.get("error", ""),
                    "tools": result.get("tools") or []}
        finally:
            store.close()

    # ================= 平台：通知 =================

    @app.get("/api/platform/notify/channels")
    def platform_notify_channels():
        store = _store()
        try:
            channels = store.notify_channels()
            return {"channels": channels, "total": len(channels)}
        finally:
            store.close()

    @app.post("/api/platform/notify/channels")
    def platform_notify_channel_create(req: NotifyChannelRequest):
        store = _store()
        try:
            if not (req.url or "").strip():
                raise HTTPException(400, "url 不能为空")
            ch = store.save_channel(req.model_dump())
            return {"status": "created", "channel": ch}
        finally:
            store.close()

    @app.patch("/api/platform/notify/channels/{cid}")
    def platform_notify_channel_update(cid: int, req: NotifyChannelRequest):
        store = _store()
        try:
            cur = store.get_channel(cid)
            if cur is None:
                raise HTTPException(404, f"渠道不存在: {cid}")
            data = {**cur, **{k: v for k, v in req.model_dump().items() if v not in (None, "")}}
            if not str(data.get("url", "")).strip():
                raise HTTPException(400, "url 不能为空")
            return {"status": "saved", "channel": store.save_channel(data, cid=cid)}
        finally:
            store.close()

    @app.delete("/api/platform/notify/channels/{cid}")
    def platform_notify_channel_delete(cid: int):
        store = _store()
        try:
            if not store.delete_channel(cid):
                raise HTTPException(404, f"渠道不存在: {cid}")
            return {"status": "deleted", "id": cid}
        finally:
            store.close()

    @app.post("/api/platform/notify/channels/{cid}/test")
    def platform_notify_channel_test(cid: int):
        from camty import notify as notify_mod

        store = _store()
        try:
            ch = store.get_channel(cid)
            if ch is None:
                raise HTTPException(404, f"渠道不存在: {cid}")
            ok, msg = notify_mod.test_channel(ch)
            return {"ok": ok, "message": msg}
        finally:
            store.close()

    @app.get("/api/platform/notify/deliveries")
    def platform_notify_deliveries(limit: int = 100):
        store = _store()
        try:
            return {"deliveries": store.deliveries(limit=min(max(limit, 1), 500))}
        finally:
            store.close()

    @app.post("/api/platform/notify/deliveries/{did}/retry")
    def platform_notify_delivery_retry(did: int):
        from camty import notify as notify_mod

        store = _store()
        try:
            d = store.get_delivery(did)
            if d is None:
                raise HTTPException(404, f"投递记录不存在: {did}")
            ch = store.get_channel(d.get("channel_id")) if d.get("channel_id") else None
            if ch is None:
                raise HTTPException(400, "关联渠道已删除，无法重试")
            ok, msg = notify_mod.send_channel(ch, d.get("payload") or "")
            store.add_delivery(ch["id"], ch["name"], ch["type"], ok,
                               "重试成功" if ok else "重试失败", msg, d.get("payload") or "")
            return {"ok": ok, "message": msg}
        finally:
            store.close()

    # ================= 平台：任务分类 / 模板 / 元数据 / 归档 =================

    @app.get("/api/platform/categories")
    def platform_categories():
        store = _store()
        try:
            return {"categories": store.categories()}
        finally:
            store.close()

    @app.post("/api/platform/categories")
    def platform_category_create(req: CategoryRequest):
        name = (req.name or "").strip()
        if not name:
            raise HTTPException(400, "分类名称不能为空")
        store = _store()
        try:
            if any(c["name"] == name for c in store.categories()):
                raise HTTPException(409, f"分类已存在: {name}")
            return {"status": "created", "category": store.create_category(name)}
        finally:
            store.close()

    @app.patch("/api/platform/categories/{cid}")
    def platform_category_rename(cid: int, req: CategoryRequest):
        name = (req.name or "").strip()
        if not name:
            raise HTTPException(400, "分类名称不能为空")
        store = _store()
        try:
            if not store.rename_category(cid, name):
                raise HTTPException(404, f"分类不存在: {cid}")
            return {"status": "saved", "id": cid, "name": name}
        finally:
            store.close()

    @app.delete("/api/platform/categories/{cid}")
    def platform_category_delete(cid: int):
        store = _store()
        try:
            if not store.delete_category(cid):
                raise HTTPException(404, f"分类不存在: {cid}")
            return {"status": "deleted", "id": cid}
        finally:
            store.close()

    @app.get("/api/platform/templates")
    def platform_templates():
        store = _store()
        try:
            return {"templates": store.templates()}
        finally:
            store.close()

    @app.post("/api/platform/templates")
    def platform_template_create(req: TemplateRequest):
        name = (req.name or "").strip()
        if not name:
            raise HTTPException(400, "模板名称不能为空")
        store = _store()
        try:
            return {"status": "created", "template": store.save_template(req.model_dump())}
        finally:
            store.close()

    @app.patch("/api/platform/templates/{tid}")
    def platform_template_update(tid: int, req: TemplateRequest):
        store = _store()
        try:
            cur = store.get_template(tid)
            if cur is None:
                raise HTTPException(404, f"模板不存在: {tid}")
            data = {**cur, **{k: v for k, v in req.model_dump().items() if v not in (None, "")}}
            return {"status": "saved", "template": store.save_template(data, tid=tid)}
        finally:
            store.close()

    @app.delete("/api/platform/templates/{tid}")
    def platform_template_delete(tid: int):
        store = _store()
        try:
            if not store.delete_template(tid):
                raise HTTPException(404, f"模板不存在: {tid}")
            return {"status": "deleted", "id": tid}
        finally:
            store.close()

    @app.get("/api/platform/tasks/meta")
    def platform_tasks_meta():
        store = _store()
        try:
            return {"meta": store.task_meta()}
        finally:
            store.close()

    @app.patch("/api/platform/tasks/{name}/meta")
    def platform_task_meta_patch(name: str, req: TaskMetaRequest):
        store = _store()
        try:
            store.set_task_meta(name, category_id=req.category_id, pinned=req.pinned)
            return {"status": "saved", "name": name, **store.task_meta().get(name, {})}
        finally:
            store.close()

    @app.post("/api/platform/tasks/create")
    def platform_task_create(req: TaskCreateRequest):
        """按模板/参数新建交战 YAML（写入 engagements/<name>.yaml）。"""
        import yaml

        name = (req.name or "").strip()
        if not name or not _NAME_RE.fullmatch(name):
            raise HTTPException(400, "交战名称仅允许字母/数字/._-（以字母或数字开头，最长 64）")
        root = Path.cwd() / "engagements"
        root.mkdir(parents=True, exist_ok=True)
        target = root / f"{name}.yaml"
        if target.exists():
            raise HTTPException(409, f"交战配置已存在: {name}")
        store = _store()
        try:
            pack = (req.pack or "").strip()
            scope = dict(req.scope or {})
            constraints = list(req.constraints or [])
            goal = (req.goal or "").strip()
            if req.template_id:
                tpl = store.get_template(req.template_id)
                if tpl is None:
                    raise HTTPException(404, f"模板不存在: {req.template_id}")
                pack = pack or (tpl.get("pack") or "").strip()
                scope = scope or dict(tpl.get("scope") or {})
                constraints = constraints or list(tpl.get("constraints") or [])
                goal = goal or tpl.get("goal") or ""
        finally:
            store.close()
        if not pack:
            raise HTTPException(400, "pack 不能为空（请指定场景包或选择带 pack 的模板）")
        if not (scope.get("domains") or scope.get("cidrs") or scope.get("ips")):
            raise HTTPException(400, "scope 至少需要 domains / cidrs / ips 之一")
        cfg: dict = {"name": name, "pack": pack, "scope": scope, "auto_confirm": False}
        if goal:
            cfg["objective"] = {"title": goal, "min_verified_findings": 1}
        if constraints:
            cfg["constraints"] = constraints
        target.write_text(yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False), encoding="utf-8")
        try:
            app_mod._engagement(name)  # 验证可加载（坏 pack 立即报错）
        except Exception as exc:  # noqa: BLE001
            target.unlink(missing_ok=True)
            app_mod._ENGAGEMENTS.pop(name, None)
            raise HTTPException(400, f"交战配置校验失败: {exc}") from exc
        return {"status": "created", "name": name, "path": str(target)}

    def _archive_root() -> Path:
        return platform.state_dir() / "archives"

    @app.post("/api/platform/tasks/{name}/archive")
    def platform_task_archive(name: str):
        """归档交战：打包 YAML + 交战目录为 zip，随后移除原文件。"""
        root = Path.cwd() / "engagements"
        match = next((p for p in root.glob("*.yaml") if p.stem == name), None)
        if match is None:
            raise HTTPException(404, f"交战不存在: {name}")
        if app_mod._ENGINE_STATE.get(name, {}).get("status") == "running":
            raise HTTPException(409, "引擎运行中，无法归档（请先停止引擎）")
        eng_dir = root / name
        archive_root = _archive_root()
        archive_root.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        zip_path = archive_root / f"{name}-{stamp}.zip"
        meta = {}
        try:
            from camty.agent.state import Engagement

            eng = app_mod._ENGAGEMENTS.get(name) or Engagement(match)
            meta = {"findings": len(eng.ledger.findings), "pack": eng.pack.get("name", "")}
        except Exception:  # noqa: BLE001
            logging.exception("归档时读取交战元数据失败: %s", name)
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.write(match, f"engagements/{match.name}")
            if eng_dir.is_dir():
                for p in eng_dir.rglob("*"):
                    if p.is_file():
                        zf.write(p, f"engagements/{name}/{p.relative_to(eng_dir).as_posix()}")
        match.unlink()
        # 先关闭内存中该交战的 SQLite 连接（Windows 上打开的文件无法删除）
        old = app_mod._ENGAGEMENTS.pop(name, None)
        if old is not None:
            try:
                old.close()
            except Exception:  # noqa: BLE001
                logging.exception("归档关闭交战连接失败: %s", name)
        if eng_dir.is_dir():
            shutil.rmtree(eng_dir)
        app_mod._ENGINE_STATE.pop(name, None)
        store = _store()
        try:
            arch = store.add_archive(name, str(zip_path), meta)
            return {"status": "archived", "archive": arch}
        finally:
            store.close()

    @app.get("/api/platform/task-archives")
    def platform_task_archives():
        store = _store()
        try:
            items = store.archives()
            for it in items:
                it["exists"] = Path(it["archive_path"]).is_file()
            return {"items": items, "total": len(items)}
        finally:
            store.close()

    @app.post("/api/platform/task-archives/{aid}/restore")
    def platform_task_archive_restore(aid: int):
        store = _store()
        try:
            arch = store.get_archive(aid)
            if arch is None:
                raise HTTPException(404, f"归档不存在: {aid}")
            zip_path = Path(arch["archive_path"])
            if not zip_path.is_file():
                raise HTTPException(404, "归档文件已丢失")
            root = Path.cwd() / "engagements"
            root.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(zip_path) as zf:
                for member in zf.namelist():
                    parts = member.replace("\\", "/").split("/")
                    if (not member.startswith("engagements/") or ".." in parts
                            or member.startswith("/") or ":" in member):
                        raise HTTPException(400, "归档内容非法")
                zf.extractall(Path.cwd())
            app_mod._ENGAGEMENTS.pop(arch["name"], None)
            return {"status": "restored", "name": arch["name"]}
        finally:
            store.close()

    @app.delete("/api/platform/task-archives/{aid}")
    def platform_task_archive_delete(aid: int):
        store = _store()
        try:
            arch = store.get_archive(aid)
            if arch is None:
                raise HTTPException(404, f"归档不存在: {aid}")
            zip_path = Path(arch["archive_path"])
            if zip_path.is_file():
                zip_path.unlink()
            store.delete_archive(aid)
            return {"status": "deleted", "id": aid}
        finally:
            store.close()

    # ================= 平台：LLM 录制 =================

    @app.get("/api/platform/llm/recording")
    def platform_llm_recording():
        from camty import recorder

        return {"enabled": recorder.enabled()}

    @app.post("/api/platform/llm/recording")
    def platform_llm_recording_set(req: RecordingRequest):
        from camty import recorder

        store = _store()
        try:
            store.set_setting("llm_recording", bool(req.enabled))
        finally:
            store.close()
        recorder.set_enabled(bool(req.enabled))
        return {"enabled": recorder.enabled()}

    @app.get("/api/platform/llm/records")
    def platform_llm_records(page: int = 1, size: int = 20, q: str = "", provider: str = "",
                             model: str = "", role: str = "", ok: str = "",
                             engagement: str = ""):
        store = _store()
        try:
            size = min(max(size, 1), 200)
            offset = max(page - 1, 0) * size
            result = store.llm_records(limit=size, offset=offset, q=q, provider=provider,
                                       model=model, role=role, ok=ok, engagement=engagement)
            result["page"] = page
            result["size"] = size
            return result
        finally:
            store.close()

    @app.get("/api/platform/llm/records/stats")
    def platform_llm_records_stats():
        store = _store()
        try:
            return store.llm_record_stats()
        finally:
            store.close()

    @app.get("/api/platform/llm/records/{rid}")
    def platform_llm_record_detail(rid: int):
        store = _store()
        try:
            rec = store.llm_record(rid)
            if rec is None:
                raise HTTPException(404, f"记录不存在: {rid}")
            return rec
        finally:
            store.close()

    @app.delete("/api/platform/llm/records")
    async def platform_llm_records_delete(req: Request):
        try:
            body = await req.json()
        except Exception:  # noqa: BLE001
            body = {}
        ids = body.get("ids") if isinstance(body, dict) else None
        store = _store()
        try:
            n = store.delete_llm_records([int(i) for i in ids] if ids else None)
            return {"deleted": n}
        finally:
            store.close()

    # ================= 平台：Skill 导入（Markdown / ZIP） =================

    @app.post("/api/platform/skills/import")
    async def platform_skill_import(request: Request, overwrite: bool = False):
        """导入用户技能：multipart 字段 file（.zip 自动解压释放，.md 单文件导入）。"""
        from camty import skill_import
        from camty.adapters.skill_lookup import SkillLookupAdapter, user_skills_dir

        form = await request.form()
        uploads = [v for k, v in form.multi_items() if k == "file"]
        if not uploads:
            raise HTTPException(400, "缺少上传文件（表单字段 file）")
        root = user_skills_dir()
        try:
            user_root = root.resolve()
        except OSError:
            user_root = root
        builtin_roots = []
        for other in SkillLookupAdapter()._roots():
            try:
                if other.resolve() != user_root:
                    builtin_roots.append(other)
            except OSError:
                continue
        imported, errors = [], []
        for upload in uploads:
            filename = getattr(upload, "filename", "") or "skill.md"
            data = await upload.read()
            lower = filename.lower()
            try:
                if lower.endswith(".zip"):
                    result = skill_import.import_zip(
                        data, root, builtin_roots, overwrite=overwrite,
                        fallback_name=Path(filename).stem)
                elif lower.endswith((".md", ".markdown", ".txt")):
                    result = skill_import.import_markdown(
                        filename, data, root, builtin_roots, overwrite=overwrite)
                else:
                    errors.append(f"{filename}: 仅支持 .zip 或 .md 文件")
                    continue
                imported.append(result)
            except skill_import.SkillImportError as exc:
                errors.append(f"{filename}: {exc}")
            except OSError as exc:
                errors.append(f"{filename}: 写入失败 {exc}")
        if not imported and errors:
            first = errors[0]
            if "已存在同名内置技能" in first or "已存在" in first or "请确认覆盖" in first:
                raise HTTPException(409, "；".join(errors))
            raise HTTPException(400, "；".join(errors))
        return {"imported": imported, "errors": errors}

    # ================= 平台：Skill 文件管理（用户技能目录） =================

    def _skill_root_dir(name: str, user_only: bool = False) -> tuple[Path, bool]:
        from camty.adapters.skill_lookup import SkillLookupAdapter, user_skills_dir

        if not _NAME_RE.fullmatch(name):
            raise HTTPException(400, "非法技能名称")
        try:
            user_root = user_skills_dir().resolve()
        except OSError:
            user_root = user_skills_dir()
        for root in SkillLookupAdapter()._roots():
            d = root / name
            if d.is_dir() and (d / "SKILL.md").is_file():
                try:
                    is_user = root.resolve() == user_root and (d / ".user").exists()
                except OSError:
                    is_user = False
                if user_only and not is_user:
                    raise HTTPException(400, "内置技能不可在控制台修改文件（请编辑仓库 skills/ 目录）")
                return d, is_user
        raise HTTPException(404, f"技能不存在: {name}")

    def _skill_file(skill_dir: Path, rel: str) -> Path:
        rel = (rel or "").replace("\\", "/").strip().lstrip("/")
        if not rel or ".." in rel.split("/"):
            raise HTTPException(400, "非法文件路径")
        target = (skill_dir / rel).resolve()
        if skill_dir.resolve() not in target.parents and target != skill_dir.resolve():
            raise HTTPException(400, "路径越界")
        return target

    @app.get("/api/platform/skills/{name}/files")
    def platform_skill_files(name: str):
        d, is_user = _skill_root_dir(name)
        files = []
        for p in sorted(d.rglob("*")):
            if p.is_file() and "__pycache__" not in p.parts:
                try:
                    st = p.stat()
                    size, mtime = st.st_size, int(st.st_mtime)
                except OSError:
                    size, mtime = 0, 0
                files.append({"path": p.relative_to(d).as_posix(), "size": size, "mtime": mtime})
        return {"skill": name, "user": is_user, "files": files}

    @app.get("/api/platform/skills/{name}/files/{file:path}")
    def platform_skill_file_read(name: str, file: str):
        d, is_user = _skill_root_dir(name)
        target = _skill_file(d, file)
        if not target.is_file():
            raise HTTPException(404, f"文件不存在: {file}")
        if target.stat().st_size > 512 * 1024:
            raise HTTPException(400, "文件过大（>512KB），无法在线编辑")
        try:
            content = target.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise HTTPException(400, f"读取失败: {exc}") from exc
        return {"skill": name, "user": is_user, "path": file, "content": content}

    @app.put("/api/platform/skills/{name}/files/{file:path}")
    async def platform_skill_file_write(name: str, file: str, req: Request):
        d, _ = _skill_root_dir(name, user_only=True)
        try:
            body = await req.json()
        except Exception:  # noqa: BLE001
            body = {}
        content = str(body.get("content", ""))
        target = _skill_file(d, file)
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        except OSError as exc:
            raise HTTPException(400, f"写入失败: {exc}") from exc
        return {"ok": True, "path": file}

    @app.delete("/api/platform/skills/{name}/files/{file:path}")
    def platform_skill_file_delete(name: str, file: str):
        d, _ = _skill_root_dir(name, user_only=True)
        target = _skill_file(d, file)
        if file.replace("\\", "/").strip() == "SKILL.md":
            raise HTTPException(400, "SKILL.md 不能删除（可删除整个技能）")
        if not target.is_file():
            raise HTTPException(404, f"文件不存在: {file}")
        try:
            target.unlink()
        except OSError as exc:
            raise HTTPException(400, f"删除失败: {exc}") from exc
        return {"ok": True, "path": file}

    @app.post("/api/platform/skills/{name}/dirs")
    async def platform_skill_dir_create(name: str, req: Request):
        d, _ = _skill_root_dir(name, user_only=True)
        try:
            body = await req.json()
        except Exception:  # noqa: BLE001
            body = {}
        rel = str(body.get("path", "")).replace("\\", "/").strip()
        if not rel or ".." in rel.split("/"):
            raise HTTPException(400, "非法目录路径")
        target = _skill_file(d, rel)
        try:
            target.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise HTTPException(400, f"创建失败: {exc}") from exc
        return {"ok": True, "path": rel}

    # ================= 平台：工具说明覆盖 =================

    @app.get("/api/platform/tools/overrides")
    def platform_tool_overrides():
        store = _store()
        try:
            return {"overrides": store.get_setting("tool_overrides", {}) or {}}
        finally:
            store.close()

    @app.put("/api/platform/tools/overrides/{name}")
    async def platform_tool_override_set(name: str, req: Request):
        from camty.adapters.registry import REGISTRY

        if name not in REGISTRY:
            raise HTTPException(404, f"适配器不存在: {name}")
        try:
            body = await req.json()
        except Exception:  # noqa: BLE001
            body = {}
        desc = str(body.get("description", "")).strip()[:600]
        store = _store()
        try:
            overrides = dict(store.get_setting("tool_overrides", {}) or {})
            if desc:
                overrides[name] = desc
            else:
                overrides.pop(name, None)
            store.set_setting("tool_overrides", overrides)
            return {"ok": True, "name": name, "description": desc}
        finally:
            store.close()

    # ================= 平台：工作空间 =================

    def _ws_root(engagement: str | None) -> Path:
        from camty import workspace

        eng_dir = None
        if engagement:
            eng = app_mod._engagement(engagement)
            eng_dir = eng.dir
        return workspace.workspace_root(eng_dir)

    @app.get("/api/platform/workspace/list")
    def platform_ws_list(path: str = "", engagement: str = ""):
        from camty import workspace

        try:
            return workspace.list_dir(_ws_root(engagement or None), path)
        except workspace.WorkspaceError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.get("/api/platform/workspace/read")
    def platform_ws_read(path: str, engagement: str = ""):
        from camty import workspace

        try:
            return workspace.read_file(_ws_root(engagement or None), path)
        except workspace.WorkspaceError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.post("/api/platform/workspace/write")
    async def platform_ws_write(req: Request):
        from camty import workspace

        try:
            body = await req.json()
        except Exception:  # noqa: BLE001
            body = {}
        path = str(body.get("path", ""))
        content = str(body.get("content", ""))
        engagement = str(body.get("engagement", ""))
        try:
            return workspace.write_file(_ws_root(engagement or None), path, content)
        except workspace.WorkspaceError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.post("/api/platform/workspace/mkdir")
    async def platform_ws_mkdir(req: Request):
        from camty import workspace

        try:
            body = await req.json()
        except Exception:  # noqa: BLE001
            body = {}
        try:
            return workspace.mkdir(_ws_root(str(body.get("engagement", "")) or None),
                                   str(body.get("path", "")))
        except workspace.WorkspaceError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.delete("/api/platform/workspace/delete")
    def platform_ws_delete(path: str, engagement: str = ""):
        from camty import workspace

        try:
            return workspace.delete_path(_ws_root(engagement or None), path)
        except workspace.WorkspaceError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.post("/api/platform/workspace/upload")
    async def platform_ws_upload(request: Request, path: str = "", engagement: str = ""):
        from camty import workspace

        form = await request.form()
        files = [v for k, v in form.multi_items() if k == "file"]
        if not files:
            raise HTTPException(400, "未提供文件（表单字段名 file）")
        root = _ws_root(engagement or None)
        uploaded = []
        for f in files:
            filename = getattr(f, "filename", "") or "upload.bin"
            data = await f.read()
            try:
                uploaded.append(workspace.save_upload(root, path, filename, data))
            except workspace.WorkspaceError as exc:
                raise HTTPException(400, str(exc)) from exc
        return {"uploaded": len(uploaded), "files": uploaded}

    @app.get("/api/platform/workspace/download")
    def platform_ws_download(path: str, engagement: str = ""):
        from camty import workspace

        root = _ws_root(engagement or None)
        try:
            target = workspace._resolve(root, path)  # noqa: SLF001
        except workspace.WorkspaceError as exc:
            raise HTTPException(400, str(exc)) from exc
        if not target.is_file():
            raise HTTPException(404, f"文件不存在: {path}")
        return FileResponse(str(target), filename=target.name)

    # ================= 平台：自由对话 =================

    @app.get("/api/platform/chat/conversations")
    def platform_chat_conversations():
        store = _store()
        try:
            convs = store.conversations()
            for c in convs:
                c["message_count"] = len(store.messages(c["id"], limit=1000))
            return {"conversations": convs}
        finally:
            store.close()

    @app.post("/api/platform/chat/conversations")
    def platform_chat_conversation_create(req: ConversationRequest):
        store = _store()
        try:
            return {"status": "created",
                    "conversation": store.create_conversation(req.title, req.engagement)}
        finally:
            store.close()

    @app.get("/api/platform/chat/conversations/{cid}")
    def platform_chat_conversation_detail(cid: int):
        store = _store()
        try:
            conv = store.get_conversation(cid)
            if conv is None:
                raise HTTPException(404, f"对话不存在: {cid}")
            return {"conversation": conv, "messages": store.messages(cid)}
        finally:
            store.close()

    @app.patch("/api/platform/chat/conversations/{cid}")
    def platform_chat_conversation_patch(cid: int, req: ConversationRequest):
        store = _store()
        try:
            if store.get_conversation(cid) is None:
                raise HTTPException(404, f"对话不存在: {cid}")
            store.update_conversation(cid, title=req.title or None,
                                      engagement=req.engagement or None)
            return {"status": "saved", "conversation": store.get_conversation(cid)}
        finally:
            store.close()

    @app.delete("/api/platform/chat/conversations/{cid}")
    def platform_chat_conversation_delete(cid: int):
        store = _store()
        try:
            if not store.delete_conversation(cid):
                raise HTTPException(404, f"对话不存在: {cid}")
            return {"status": "deleted", "id": cid}
        finally:
            store.close()

    @app.post("/api/platform/chat/conversations/{cid}/messages")
    def platform_chat_send(cid: int, req: ChatMessageRequest):
        from camty import chat as chat_mod
        from camty.llm.router import LLMRouter

        content = (req.content or "").strip()
        if not content:
            raise HTTPException(400, "消息内容不能为空")
        store = _store()
        try:
            conv = store.get_conversation(cid)
            if conv is None:
                raise HTTPException(404, f"对话不存在: {cid}")
            history = [{"role": m["role"], "content": m["content"]}
                       for m in store.messages(cid)]
            store.add_message(cid, "user", content)
            eng = None
            if req.use_context and conv.get("engagement"):
                try:
                    eng = app_mod._engagement(conv["engagement"])
                except HTTPException:
                    eng = None
        finally:
            store.close()
        try:
            answer = chat_mod.reply(LLMRouter(), history, content, eng=eng)
        except Exception as exc:  # noqa: BLE001 - LLM 未配置等给出可读错误
            logging.exception("自由对话失败: %s", cid)
            raise HTTPException(503, f"对话失败: {exc}") from exc
        store = _store()
        try:
            store.add_message(cid, "assistant", answer)
            if conv.get("title") in ("", "新对话") and len(history) == 0:
                store.update_conversation(cid, title=content[:40])
            return {"answer": answer, "conversation": store.get_conversation(cid),
                    "messages": store.messages(cid)}
        finally:
            store.close()

    # ================= 平台：资产同步（ScopeSentry） =================

    @app.get("/api/platform/sync/scopesentry/status")
    def platform_sync_status():
        from camty import sssync

        store = _store()
        try:
            return sssync.status(store)
        finally:
            store.close()

    @app.post("/api/platform/sync/scopesentry/datasource")
    def platform_sync_datasource(req: SyncDatasourceRequest):
        from camty import sssync

        store = _store()
        try:
            cfg = sssync.save_config(store, req.url, req.api_key, req.enabled,
                                     req.page_size, req.max_per_type)
            return {"status": "saved", **{k: v for k, v in cfg.items() if k != "api_key"},
                    "configured": bool(cfg["url"] and cfg["api_key"])}
        finally:
            store.close()

    @app.get("/api/platform/sync/scopesentry/projects")
    def platform_sync_projects():
        from camty import sssync

        store = _store()
        try:
            return sssync.list_projects(store)
        finally:
            store.close()

    @app.get("/api/platform/sync/scopesentry/tasks")
    def platform_sync_tasks():
        from camty import sssync

        store = _store()
        try:
            return sssync.list_tasks(store)
        finally:
            store.close()

    @app.post("/api/platform/sync/scopesentry/sync")
    def platform_sync_run(req: SyncRunRequest):
        from camty import sssync

        if not req.engagement.strip():
            raise HTTPException(400, "请指定要同步入图的交战（engagement 字段）")
        if not req.targets:
            raise HTTPException(400, "请先选择要同步的项目或任务")
        eng = app_mod._engagement(req.engagement.strip())
        store = _store()
        try:
            result = sssync.run_sync(store, eng, req.dimension, req.targets,
                                     req.asset_types or None, req.page_size or None)
            if not result.get("ok"):
                raise HTTPException(400, result.get("error", "同步失败"))
            eng.audit.record("scopesentry-sync",
                             {"dimension": req.dimension, "targets": req.targets[:20],
                              "asset_types": req.asset_types}, ok=True,
                             note=f"面板资产同步 {result.get('synced')}")
            eng.save_state()
            return result
        finally:
            store.close()

    # ================= 平台：资产拦截规则 =================

    @app.get("/api/platform/asset-rules")
    def platform_asset_rules():
        from camty.guardrail.asset_intercept import KINDS, KIND_LABELS

        store = _store()
        try:
            return {"rules": store.asset_rules(), "kinds": list(KINDS),
                    "labels": KIND_LABELS}
        finally:
            store.close()

    @app.post("/api/platform/asset-rules")
    def platform_asset_rule_create(req: AssetRuleRequest):
        from camty.guardrail.asset_intercept import KINDS

        if req.kind not in KINDS:
            raise HTTPException(400, f"kind 仅支持 {' / '.join(KINDS)}")
        pattern = (req.pattern or "").strip()
        if not pattern:
            raise HTTPException(400, "pattern 不能为空")
        store = _store()
        try:
            return {"status": "created",
                    "rule": store.save_asset_rule({**req.model_dump(), "pattern": pattern})}
        finally:
            store.close()

    @app.put("/api/platform/asset-rules/{rid}")
    def platform_asset_rule_update(rid: int, req: AssetRuleRequest):
        from camty.guardrail.asset_intercept import KINDS

        if req.kind not in KINDS:
            raise HTTPException(400, f"kind 仅支持 {' / '.join(KINDS)}")
        pattern = (req.pattern or "").strip()
        if not pattern:
            raise HTTPException(400, "pattern 不能为空")
        store = _store()
        try:
            if not any(r["id"] == rid for r in store.asset_rules()):
                raise HTTPException(404, f"规则不存在: {rid}")
            return {"status": "saved",
                    "rule": store.save_asset_rule({**req.model_dump(), "pattern": pattern}, rid=rid)}
        finally:
            store.close()

    @app.post("/api/platform/asset-rules/{rid}/toggle")
    async def platform_asset_rule_toggle(rid: int, req: Request):
        try:
            body = await req.json()
        except Exception:  # noqa: BLE001
            body = {}
        store = _store()
        try:
            if not store.toggle_asset_rule(rid, bool(body.get("enabled", True))):
                raise HTTPException(404, f"规则不存在: {rid}")
            return {"ok": True, "enabled": bool(body.get("enabled", True))}
        finally:
            store.close()

    @app.delete("/api/platform/asset-rules/{rid}")
    def platform_asset_rule_delete(rid: int):
        store = _store()
        try:
            if not store.delete_asset_rule(rid):
                raise HTTPException(404, f"规则不存在: {rid}")
            return {"status": "deleted", "id": rid}
        finally:
            store.close()

    # ================= 平台：任务级拦截规则 =================

    @app.get("/api/engagements/{name}/intercept-rules")
    def engagement_intercept_rules(name: str):
        from camty.guardrail.asset_intercept import KINDS, KIND_LABELS

        app_mod._engagement(name)
        store = _store()
        try:
            return {"rules": store.task_intercept_rules(name), "kinds": list(KINDS),
                    "labels": KIND_LABELS}
        finally:
            store.close()

    @app.post("/api/engagements/{name}/intercept-rules")
    def engagement_intercept_rule_create(name: str, req: TaskRuleRequest):
        from camty.guardrail.asset_intercept import KINDS

        app_mod._engagement(name)
        if req.kind not in KINDS:
            raise HTTPException(400, f"kind 仅支持 {' / '.join(KINDS)}")
        pattern = (req.pattern or "").strip()
        if not pattern:
            raise HTTPException(400, "pattern 不能为空")
        if req.action not in ("block", "allow"):
            raise HTTPException(400, "action 仅支持 block / allow")
        store = _store()
        try:
            return {"status": "created",
                    "rule": store.save_task_rule(name, {**req.model_dump(), "pattern": pattern})}
        finally:
            store.close()

    @app.put("/api/engagements/{name}/intercept-rules/{rid}")
    def engagement_intercept_rule_update(name: str, rid: int, req: TaskRuleRequest):
        from camty.guardrail.asset_intercept import KINDS

        app_mod._engagement(name)
        if req.kind not in KINDS:
            raise HTTPException(400, f"kind 仅支持 {' / '.join(KINDS)}")
        if req.action not in ("block", "allow"):
            raise HTTPException(400, "action 仅支持 block / allow")
        store = _store()
        try:
            if not any(r["id"] == rid for r in store.task_intercept_rules(name)):
                raise HTTPException(404, f"规则不存在: {rid}")
            return {"status": "saved",
                    "rule": store.save_task_rule(name, {**req.model_dump(),
                                                        "pattern": (req.pattern or "").strip()}, rid=rid)}
        finally:
            store.close()

    @app.post("/api/engagements/{name}/intercept-rules/{rid}/toggle")
    async def engagement_intercept_rule_toggle(name: str, rid: int, req: Request):
        try:
            body = await req.json()
        except Exception:  # noqa: BLE001
            body = {}
        store = _store()
        try:
            if not store.toggle_task_rule(name, rid, bool(body.get("enabled", True))):
                raise HTTPException(404, f"规则不存在: {rid}")
            return {"ok": True, "enabled": bool(body.get("enabled", True))}
        finally:
            store.close()

    @app.delete("/api/engagements/{name}/intercept-rules/{rid}")
    def engagement_intercept_rule_delete(name: str, rid: int):
        store = _store()
        try:
            if not store.delete_task_rule(name, rid):
                raise HTTPException(404, f"规则不存在: {rid}")
            return {"status": "deleted", "id": rid}
        finally:
            store.close()

    # ================= 平台：审批队列 =================

    @app.get("/api/platform/pending")
    def platform_pending(engagement: str = ""):
        from camty.guardrail import pending as pending_mod

        return {"pending": pending_mod.list_pending(engagement or None)}

    @app.post("/api/platform/pending/{rid}")
    def platform_pending_decide(rid: str, req: PendingDecisionRequest):
        from camty.guardrail import pending as pending_mod

        ok = pending_mod.resolve(rid, req.approve, req.reason)
        if not ok:
            raise HTTPException(404, "审批请求不存在或已处理")
        return {"status": "resolved", "id": rid, "approve": req.approve}

    # ================= 平台：设置 / 运行时日志 =================

    @app.get("/api/platform/settings")
    def platform_settings():
        store = _store()
        try:
            return {"settings": store.all_settings()}
        finally:
            store.close()

    @app.put("/api/platform/settings")
    def platform_settings_set(req: SettingRequest):
        key = (req.key or "").strip()
        if not key or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", key):
            raise HTTPException(400, "非法设置键")
        store = _store()
        try:
            store.set_setting(key, req.value)
            return {"status": "saved", "key": key, "value": req.value}
        finally:
            store.close()

    @app.get("/api/platform/logs")
    def platform_logs(tail: int = 200, level: str = "", q: str = ""):
        from camty import runlog

        runlog.install()
        return {"entries": runlog.entries(limit=min(max(tail, 1), 500), level=level, q=q)}

    # ================= 交战：引擎控制 / 目标 / 约束 / 发现编辑 / 流量清理 =================

    @app.post("/api/engagements/{name}/control")
    def engagement_control(name: str, req: EngineControlRequest):
        """引擎控制：pause/stop（置停止标记，引擎循环尽快收束）/ resume（清标记并重启引擎）。"""
        eng = app_mod._engagement(name)
        action = (req.action or "").strip().lower()
        if action in ("pause", "stop"):
            eng.context["stop_requested"] = True
            eng.save_state()
            status = "paused" if action == "pause" else "stopped"
            if app_mod._ENGINE_STATE.get(name, {}).get("status") == "running":
                app_mod._ENGINE_STATE[name] = {"status": "running", "stopping": action}
            else:
                app_mod._ENGINE_STATE[name] = {"status": status}
            eng.audit.record("engine-control", {"action": action}, ok=True,
                             note=f"operator {action} 引擎")
            return {"status": status, "action": action}
        if action == "resume":
            eng.context.pop("stop_requested", None)
            eng.save_state()
            if app_mod._ENGINE_STATE.get(name, {}).get("status") == "running":
                return {"status": "running", "action": action}
            from camty.api.app import EngineRequest

            result = app_mod.start_engine(name, EngineRequest(agent=True))
            return {"status": result.get("status"), "action": action}
        raise HTTPException(400, "action 仅支持 pause / stop / resume")

    @app.get("/api/engagements/{name}/goals")
    def engagement_goals(name: str):
        eng = app_mod._engagement(name)
        goals = list(eng.context.get("goals") or [])
        return {"goals": goals, "objective": eng.cfg.get("objective") or {}}

    @app.post("/api/engagements/{name}/goals")
    def engagement_goal_add(name: str, req: GoalRequest):
        eng = app_mod._engagement(name)
        text = (req.text or "").strip()
        if not text:
            raise HTTPException(400, "目标内容不能为空")
        goals = list(eng.context.get("goals") or [])
        gid = f"G-{len(goals) + 1:02d}"
        item = {"id": gid, "text": text[:400], "done_when": (req.done_when or "").strip()[:200],
                "created_ts": _now()}
        goals.append(item)
        eng.context["goals"] = goals
        eng.save_state()
        try:
            from camty.agent.blackboard import Blackboard

            Blackboard(eng).add("goal", f"operator 新增目标: {text[:200]}", source="panel")
        except Exception:  # noqa: BLE001
            logging.exception("写入黑板目标通知失败")
        return {"status": "created", "goal": item}

    @app.patch("/api/engagements/{name}/goals/{gid}")
    def engagement_goal_patch(name: str, gid: str, req: GoalPatchRequest):
        eng = app_mod._engagement(name)
        goals = list(eng.context.get("goals") or [])
        item = next((g for g in goals if g.get("id") == gid), None)
        if item is None:
            raise HTTPException(404, f"目标不存在: {gid}")
        if (req.text or "").strip():
            item["text"] = req.text.strip()[:400]
        if req.done_when is not None:
            item["done_when"] = req.done_when.strip()[:200]
        eng.context["goals"] = goals
        eng.save_state()
        return {"status": "saved", "goal": item}

    @app.delete("/api/engagements/{name}/goals/{gid}")
    def engagement_goal_delete(name: str, gid: str):
        eng = app_mod._engagement(name)
        goals = list(eng.context.get("goals") or [])
        kept = [g for g in goals if g.get("id") != gid]
        if len(kept) == len(goals):
            raise HTTPException(404, f"目标不存在: {gid}")
        eng.context["goals"] = kept
        eng.save_state()
        return {"status": "deleted", "id": gid}

    @app.get("/api/engagements/{name}/constraints")
    def engagement_constraints(name: str):
        eng = app_mod._engagement(name)
        return {"constraints": list(eng.context.get("constraints_extra") or [])}

    @app.post("/api/engagements/{name}/constraints")
    def engagement_constraint_add(name: str, req: ConstraintRequest):
        eng = app_mod._engagement(name)
        rule = (req.rule or "").strip()
        if not rule:
            raise HTTPException(400, "约束内容不能为空")
        ctype = (req.type or "deny").strip().lower()
        if ctype not in ("deny", "allow"):
            raise HTTPException(400, "type 仅支持 deny / allow")
        extra = list(eng.context.get("constraints_extra") or [])
        cid = f"C-{len(extra) + 1:02d}"
        item = {"id": cid, "type": ctype, "rule": rule[:300], "created_ts": _now()}
        extra.append(item)
        eng.context["constraints_extra"] = extra
        eng._apply_constraints_extra()
        eng.save_state()
        return {"status": "created", "constraint": item}

    @app.patch("/api/engagements/{name}/constraints/{cid}")
    def engagement_constraint_patch(name: str, cid: str, req: ConstraintRequest):
        eng = app_mod._engagement(name)
        extra = list(eng.context.get("constraints_extra") or [])
        item = next((c for c in extra if c.get("id") == cid), None)
        if item is None:
            raise HTTPException(404, f"约束不存在: {cid}")
        if (req.rule or "").strip():
            item["rule"] = req.rule.strip()[:300]
        ctype = (req.type or item.get("type", "deny")).strip().lower()
        if ctype not in ("deny", "allow"):
            raise HTTPException(400, "type 仅支持 deny / allow")
        item["type"] = ctype
        eng.context["constraints_extra"] = extra
        eng._apply_constraints_extra()
        eng.save_state()
        return {"status": "saved", "constraint": item}

    @app.delete("/api/engagements/{name}/constraints/{cid}")
    def engagement_constraint_delete(name: str, cid: str):
        eng = app_mod._engagement(name)
        extra = list(eng.context.get("constraints_extra") or [])
        kept = [c for c in extra if c.get("id") != cid]
        if len(kept) == len(extra):
            raise HTTPException(404, f"约束不存在: {cid}")
        eng.context["constraints_extra"] = kept
        eng._apply_constraints_extra()
        eng.save_state()
        return {"status": "deleted", "id": cid}

    @app.patch("/api/engagements/{name}/findings/{fid}")
    def engagement_finding_patch(name: str, fid: str, req: FindingPatchRequest):
        eng = app_mod._engagement(name)
        finding = next((f for f in eng.ledger.findings if f.id == fid), None)
        if finding is None:
            raise HTTPException(404, f"发现不存在: {fid}")
        if req.severity is not None:
            sev = req.severity.strip().lower()
            if sev not in ("critical", "high", "medium", "low", "info"):
                raise HTTPException(400, "severity 仅支持 critical/high/medium/low/info")
            finding.severity = sev
        if req.disposal is not None:
            disp = req.disposal.strip().lower()
            if disp not in ("open", "fixed"):
                raise HTTPException(400, "disposal 仅支持 open / fixed")
            finding.disposal = disp
        if req.verified is not None:
            finding.verified = bool(req.verified)
        if req.detail is not None and req.detail.strip():
            finding.detail = req.detail.strip()[:2000]
        eng.save_state()
        return {"status": "saved", "finding": {"id": finding.id, "severity": finding.severity,
                                               "disposal": finding.disposal,
                                               "verified": finding.verified,
                                               "detail": finding.detail}}

    @app.delete("/api/engagements/{name}/findings/{fid}")
    def engagement_finding_delete(name: str, fid: str):
        eng = app_mod._engagement(name)
        kept = [f for f in eng.ledger.findings if f.id != fid]
        if len(kept) == len(eng.ledger.findings):
            raise HTTPException(404, f"发现不存在: {fid}")
        eng.ledger.findings = kept
        eng.save_state()
        return {"status": "deleted", "id": fid}

    @app.delete("/api/engagements/{name}/traffic")
    def engagement_traffic_clear(name: str, host: str = ""):
        eng = app_mod._engagement(name)
        log = eng.dir / "traffic" / "traffic.jsonl"
        if not log.exists():
            return {"deleted": 0}
        lines = log.read_text(encoding="utf-8").splitlines()
        if not host:
            log.unlink()
            return {"deleted": len(lines)}
        kept, removed = [], 0
        for line in lines:
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                kept.append(line)
                continue
            if str(entry.get("host", "")) == host:
                removed += 1
            else:
                kept.append(line)
        log.write_text("\n".join(kept) + ("\n" if kept else ""), encoding="utf-8")
        return {"deleted": removed, "host": host}


def _default_planner_prompt() -> str:
    from camty.agent.engine import PLANNER_SYSTEM

    return PLANNER_SYSTEM


def _default_worker_prompt() -> str:
    from camty.agent.engine import WORKER_SYSTEM

    return WORKER_SYSTEM


def _default_retester_prompt() -> str:
    from camty.agent.retester import RETESTER_SYSTEM

    return RETESTER_SYSTEM


def _default_goals_prompt() -> str:
    from camty.agent.goals import GOALS_SYSTEM

    return GOALS_SYSTEM


def _default_chat_prompt() -> str:
    from camty.chat import CHAT_SYSTEM

    return CHAT_SYSTEM
