"""FastAPI 服务：交战面板（双图/资产/流量/过程/复测/黑板）+ 引擎控制 + SSE 活动流。

启动: uvicorn camty.api.app:app --port 47232（或 python -m camty panel）
鉴权: /api/* 要求 Bearer token（或 ?token=，SSE 用）——设置 CAMTY_PANEL_TOKEN 时用指定值；
      未设置时自动生成随机 token 并打印到 stderr（fail-secure）
（可选依赖：pip install fastapi uvicorn）
"""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import re
import secrets
import sys
import threading
from dataclasses import asdict
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel

from camty.agent.engine import Engine
from camty.agent.explore import ExplorationGraph, Todolist
from camty.agent.runner import DeterministicRunner
from camty.agent.state import Engagement
from camty.llm.router import UsageLog
from camty.report import write_report
from camty.traffic import TrafficProxy
from camty.api.ui import LOGIN_PAGE as _LOGIN_PAGE, PAGE as _PAGE

app = FastAPI(title="Camty", version="0.5.1")
_ENGAGEMENTS: dict[str, Engagement] = {}
_ENGINE_STATE: dict[str, dict] = {}
_RETEST_STATE: dict[str, dict] = {}
# P2-9：check-then-act（检查 running + 置 running）与终态写入同锁完成，
# 并发 POST 仅一个进入；后台执行仍用 threading.Thread（Engine.run 是阻塞同步代码）。
_ENGINE_LOCK = threading.Lock()
_RETEST_LOCK = threading.Lock()

_GENERATED_PANEL_TOKEN: str | None = None


def _panel_token() -> str:
    """面板 token：优先 CAMTY_PANEL_TOKEN；未设置时生成随机 token（fail-secure），
    进程生命周期内复用，首次生成打印到 stderr（模式对齐 c2/server/camty_c2.py）。"""
    global _GENERATED_PANEL_TOKEN
    env_token = os.environ.get("CAMTY_PANEL_TOKEN", "")
    if env_token:
        return env_token
    if _GENERATED_PANEL_TOKEN is None:
        _GENERATED_PANEL_TOKEN = secrets.token_hex(16)
        print(f"[camty] CAMTY_PANEL_TOKEN 未设置，已生成随机面板 token: {_GENERATED_PANEL_TOKEN}"
              "（可用 CAMTY_PANEL_TOKEN 显式指定；本进程内复用）", file=sys.stderr)
    return _GENERATED_PANEL_TOKEN


def _reset_panel_token_for_tests() -> None:
    """测试专用：清空生成的随机 token（不影响 CAMTY_PANEL_TOKEN 的优先级与生产语义）。"""
    global _GENERATED_PANEL_TOKEN
    _GENERATED_PANEL_TOKEN = None


@app.middleware("http")
async def auth_middleware(request: Request, call_next):
    """/api/* 需要 Bearer token（或 ?token=，SSE 用）；token 见 _panel_token（fail-secure）。"""
    if request.url.path.startswith("/api/") and request.url.path != "/api/login":
        token = _panel_token()
        auth = request.headers.get("Authorization", "")
        supplied = auth[7:].strip() if auth.startswith("Bearer ") else ""
        supplied = supplied or request.query_params.get("token", "")
        # 按字节比较：compare_digest 的 str 形式对非 ASCII 输入会 TypeError
        if not hmac.compare_digest(supplied.encode("utf-8"), token.encode("utf-8")):
            return JSONResponse(status_code=401, content={"detail": "面板未授权（Bearer token 错误）"})
    return await call_next(request)


class RunRequest(BaseModel):
    dry_run: bool = True
    rerun: bool = False
    vars: dict[str, str] = {}


class EngineRequest(BaseModel):
    agent: bool = True
    workers: int = 4
    budget: int = 80
    traffic: bool = False
    vars: dict[str, str] = {}


class PreauthRequest(BaseModel):
    adapter: str
    pattern: str = ".*"
    note: str = ""


class LLMProviderRequest(BaseModel):
    name: str
    kind: str = "openai"
    base_url: str = ""
    api_key: str = ""
    models: dict[str, str] = {}


class LLMTestRequest(BaseModel):
    name: str


class SkillRequest(BaseModel):
    name: str
    description: str = ""
    body: str = ""


class CustomToolRequest(BaseModel):
    name: str
    path: str


class WhitelistRequest(BaseModel):
    kind: str
    value: str


def _list_configs() -> list[Path]:
    root = Path.cwd() / "engagements"
    return sorted(root.glob("*.yaml")) if root.is_dir() else []


def _engagement(name: str) -> Engagement:
    if name not in _ENGAGEMENTS:
        match = next((p for p in _list_configs() if p.stem == name), None)
        if match is None:
            raise HTTPException(404, f"交战不存在: {name}（engagements/ 下无对应 yaml）")
        _ENGAGEMENTS[name] = Engagement(match)
    return _ENGAGEMENTS[name]


def _traffic_stats(eng: Engagement) -> dict:
    log = eng.dir / "traffic" / "traffic.jsonl"
    if not log.exists():
        return {"requests": 0, "hosts": {}}
    import json

    hosts: dict[str, int] = {}
    n = 0
    for line in log.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        n += 1
        try:
            entry = json.loads(line)
            hosts[entry.get("host", "?")] = hosts.get(entry.get("host", "?"), 0) + 1
        except json.JSONDecodeError:
            continue
    return {"requests": n, "hosts": dict(sorted(hosts.items(), key=lambda kv: -kv[1])[:20])}


# ---- 交战与执行 ----


@app.get("/api/engagements")
def list_engagements():
    out = []
    for path in _list_configs():
        try:
            eng = _ENGAGEMENTS.get(path.stem) or Engagement(path)
            _ENGAGEMENTS[path.stem] = eng
            out.append(
                {
                    "name": eng.name,
                    "pack": eng.pack.get("name"),
                    "pack_title": eng.pack.get("title"),
                    "phases": [
                        {"id": p["id"], "title": p.get("title", "")} for p in eng.pack["phases"]
                    ],
                    "findings": len(eng.ledger.findings),
                    "assets": eng.assets.coverage(),
                    "engine": _ENGINE_STATE.get(path.stem, {}).get("status", "idle"),
                }
            )
        except Exception as exc:  # noqa: BLE001 - 单个坏配置不拖垮面板
            logging.exception("面板加载交战配置失败: %s", path.stem)
            out.append({"name": path.stem, "error": str(exc)})
    return out


@app.get("/api/engagements/{name}/dashboard")
def dashboard(name: str):
    """一次拉全：台账 + 双图 + todolist + 流量 + 过程尾部。"""
    eng = _engagement(name)
    graph = ExplorationGraph(eng)
    return {
        "findings": [asdict(f) for f in eng.ledger.findings],
        "lineage": eng.ledger.lineage_summary(),
        "assets": eng.assets.coverage(),
        "asset_tree": eng.assets.tree(),
        "graph": graph.graph(),
        "todolist": Todolist(eng).items(),
        "activity": eng.db.load_activity(limit=100),
        "traffic": _traffic_stats(eng),
        "engine": _ENGINE_STATE.get(name, {"status": "idle"}),
        "retests": eng.db.load_retests(),
        "retest": _RETEST_STATE.get(name, {"status": "idle"}),
        "blackboard": eng.db.load_notes(limit=20),
    }


@app.post("/api/engagements/{name}/run/{phase}")
def run_phase(name: str, phase: str, req: RunRequest):
    eng = _engagement(name)
    try:
        eng.phase(phase)
    except KeyError as exc:
        raise HTTPException(400, str(exc)) from exc
    eng.context.update(req.vars)
    DeterministicRunner(eng).run(phase, dry_run=req.dry_run, rerun=req.rerun)
    eng.save_state()
    return {
        "status": "done",
        "dry_run": req.dry_run,
        "findings": [asdict(f) for f in eng.ledger.findings],
    }


@app.post("/api/engagements/{name}/engine")
def start_engine(name: str, req: EngineRequest):
    """后台线程启动多 agent 引擎，状态经 dashboard 轮询。"""
    eng = _engagement(name)
    with _ENGINE_LOCK:  # 锁内完成"检查 running + 置 running"，并发仅一个进入
        if _ENGINE_STATE.get(name, {}).get("status") == "running":
            return {"status": "already-running"}
        _ENGINE_STATE[name] = {"status": "running"}
    eng.context.update(req.vars)

    def _run():
        proxy = None
        try:
            import time as _time

            from camty.llm.router import LLMRouter

            eng.context.pop("stop_requested", None)
            eng.context["engine_started_ts"] = _time.strftime("%Y-%m-%d %H:%M:%S")
            router = LLMRouter() if req.agent else None
            if req.traffic:
                proxy = TrafficProxy(eng, port=8899)
                proxy.start()
                eng.context["proxy"] = proxy.proxy_url()
            ok = Engine(eng, router=router, n_workers=req.workers,
                        max_total_steps=req.budget).run()
            eng.save_state()
            with _ENGINE_LOCK:
                _ENGINE_STATE[name] = {"status": "done" if ok else "stopped"}
            try:
                from camty import notify as notify_mod

                findings = [asdict(f) for f in eng.ledger.findings]
                notify_mod.push_findings(eng, findings)
                notify_mod.send_event(
                    eng, "engine_done",
                    f"[Camty] 交战 {eng.name} 引擎结束：{'完成' if ok else '未达成'} · "
                    f"发现 {len(findings)} 项")
            except Exception:  # noqa: BLE001 - 通知失败不影响引擎结果
                logging.exception("引擎结束通知失败: %s", name)
        except Exception as exc:  # noqa: BLE001
            logging.exception("面板引擎后台执行失败: %s", name)
            with _ENGINE_LOCK:
                _ENGINE_STATE[name] = {"status": "error", "error": str(exc)[:300]}
        finally:
            if proxy:
                proxy.stop()

    threading.Thread(target=_run, daemon=True).start()
    return {"status": "started"}


class SteerRequest(BaseModel):
    message: str


@app.post("/api/engagements/{name}/steer")
def steer_engagement(name: str, req: SteerRequest):
    """人在环路：跑动中注入转向指令（worker/planner 下一轮消费）。"""
    from camty.guardrail import steer as steer_mod

    eng = _engagement(name)
    note = steer_mod.steer(eng, req.message)
    return {"status": "queued", "note": note}


@app.get("/api/engagements/{name}/steer")
def list_steer(name: str):
    from camty.guardrail import steer as steer_mod

    eng = _engagement(name)
    return {"pending": steer_mod.pending_summary(eng),
            "all": eng.context.get("steer_notes", [])}


class RetestRequest(BaseModel):
    finding_id: str
    note: str = ""


@app.post("/api/engagements/{name}/retest")
def start_retest(name: str, req: RetestRequest):
    """漏洞复测：后台线程跑独立会话，状态经 retests 端点轮询。"""
    eng = _engagement(name)
    known = {f.id for f in eng.ledger.findings}
    if req.finding_id not in known:
        raise HTTPException(400, f"台账无 finding {req.finding_id}")
    with _RETEST_LOCK:  # 锁内完成"检查 running + 置 running"，并发仅一个进入
        if _RETEST_STATE.get(name, {}).get("status") == "running":
            return {"status": "already-running"}
        _RETEST_STATE[name] = {"status": "running", "finding_id": req.finding_id}

    def _run():
        from camty.agent.retester import run_retest
        from camty.llm.router import LLMRouter

        try:
            result = run_retest(eng, LLMRouter(), req.finding_id, note=req.note)
            with _RETEST_LOCK:
                _RETEST_STATE[name] = {"status": "done", "result": result}
        except Exception as exc:  # noqa: BLE001
            logging.exception("面板复测后台执行失败: %s（finding %s）", name, req.finding_id)
            with _RETEST_LOCK:
                _RETEST_STATE[name] = {"status": "error", "error": str(exc)[:300]}

    threading.Thread(target=_run, daemon=True).start()
    return {"status": "started", "finding_id": req.finding_id}


@app.get("/api/engagements/{name}/retests")
def list_retests(name: str, finding_id: str | None = None):
    """复测历史 + 当前会话状态（面板轮询）。"""
    eng = _engagement(name)
    return {"records": eng.db.load_retests(finding_id),
            "session": _RETEST_STATE.get(name, {"status": "idle"})}


class BlackboardRequest(BaseModel):
    kind: str = "operator"
    note: str


@app.get("/api/engagements/{name}/blackboard")
def get_blackboard(name: str, limit: int = 50):
    eng = _engagement(name)
    return {"notes": eng.db.load_notes(limit=limit)}


@app.post("/api/engagements/{name}/blackboard")
def add_blackboard_note(name: str, req: BlackboardRequest):
    """operator 手写持久观察（planner/worker 下一轮继承）。"""
    eng = _engagement(name)
    if not req.note.strip():
        raise HTTPException(400, "note 不能为空")
    note_id = eng.db.add_note(req.kind.strip()[:40] or "operator", req.note.strip()[:800],
                             source="panel")
    return {"id": note_id, "status": "saved"}


# ---- 系统页数据（ARTEX 系统分组板块：LLM / Skill / 工具 / 拦截规则 / 审计日志 / 通知 / 系统配置） ----


@app.get("/api/system/llm")
def system_llm():
    """LLM provider 列表（密钥脱敏）+ 角色路由 + 支持的协议。"""
    from camty.llm.router import KINDS, LLMRouter, ROLES

    out = {"roles": list(ROLES), "kinds": list(KINDS), "providers": [], "error": ""}
    try:
        router = LLMRouter()
    except Exception as exc:  # noqa: BLE001 - vault 无主密钥等不阻塞面板
        logging.exception("面板读取 LLM 配置失败")
        out["error"] = str(exc)[:200]
        return out
    for name, cfg in router.providers.items():
        out["providers"].append({
            "name": name,
            "kind": cfg.kind,
            "base_url": cfg.base_url,
            "masked_key": cfg.masked_key(),
            "models": dict(cfg.models),
            "role_models": {r: cfg.model_for(r) for r in ROLES},
        })
    return out


@app.post("/api/system/llm")
def save_llm_provider(req: LLMProviderRequest):
    """新增/更新 LLM Provider（控制台编辑；api_key 留空保留原值）。"""
    from camty.llm.router import KINDS, LLMRouter

    name = (req.name or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,40}", name):
        raise HTTPException(400, "Provider 名称仅允许字母/数字/._-（以字母或数字开头）")
    kind = (req.kind or "openai").strip().lower()
    if kind not in KINDS:
        raise HTTPException(400, f"未知协议: {kind}（支持 {' / '.join(KINDS)}）")
    base_url = (req.base_url or "").strip().rstrip("/")
    if not base_url:
        raise HTTPException(400, "base_url 不能为空")
    try:
        router = LLMRouter()
    except Exception as exc:  # noqa: BLE001
        logging.exception("面板读取 LLM 配置失败")
        raise HTTPException(400, f"读取 LLM 配置失败: {exc}") from exc
    existing = router.providers.get(name)
    api_key = (req.api_key or "").strip()
    if not api_key and existing is not None:
        api_key = existing.api_key
    models = {str(k): str(v).strip() for k, v in (req.models or {}).items() if str(v).strip()}
    try:
        router.set_provider(name, kind, base_url, api_key, models)
    except Exception as exc:  # noqa: BLE001
        logging.exception("面板保存 LLM 配置失败")
        raise HTTPException(400, f"保存失败: {exc}") from exc
    return {"status": "saved", "name": name}


@app.delete("/api/system/llm/{name}")
def delete_llm_provider(name: str):
    from camty.llm.router import LLMRouter

    try:
        router = LLMRouter()
    except Exception as exc:  # noqa: BLE001
        logging.exception("面板读取 LLM 配置失败")
        raise HTTPException(400, f"读取 LLM 配置失败: {exc}") from exc
    if name not in router.providers:
        raise HTTPException(404, f"Provider 不存在: {name}")
    router.providers.pop(name, None)
    try:
        router.save()
    except Exception as exc:  # noqa: BLE001
        logging.exception("面板保存 LLM 配置失败")
        raise HTTPException(400, f"保存失败: {exc}") from exc
    return {"status": "deleted", "name": name}


@app.post("/api/system/llm/test")
def test_llm_provider(req: LLMTestRequest):
    """用最小请求测试 Provider 连通性（decide/default/首个模型）。"""
    from camty.llm.router import LLMRouter

    try:
        router = LLMRouter()
    except Exception as exc:  # noqa: BLE001
        logging.exception("面板读取 LLM 配置失败")
        raise HTTPException(400, f"读取 LLM 配置失败: {exc}") from exc
    cfg = router.providers.get(req.name)
    if cfg is None:
        raise HTTPException(404, f"Provider 不存在: {req.name}")
    model = cfg.model_for("decide") or cfg.model_for("default") or next(iter(cfg.models.values()), "")
    if not model:
        raise HTTPException(400, "该 Provider 未配置任何模型")
    messages = [{"role": "user", "content": "ping"}]
    try:
        if cfg.kind == "anthropic":
            res = router._chat_anthropic(cfg, model, messages, None, 30)
        elif cfg.kind == "responses":
            res = router._chat_responses(cfg, model, messages, None, 30)
        elif cfg.kind == "google":
            res = router._chat_google(cfg, model, messages, None, 30)
        else:
            res = router._chat_openai(cfg, model, messages, None, 30)
    except Exception as exc:  # noqa: BLE001
        logging.exception("面板测试 LLM Provider 失败")
        raise HTTPException(400, f"连接测试失败: {exc}") from exc
    return {"ok": True, "model": model, "reply": (res.get("content") or "")[:160]}


def _parse_skill_md(text: str, fallback_name: str) -> tuple[str, str, str]:
    """解析 SKILL.md frontmatter → (name, description, body)。支持 YAML 块标量 description。"""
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
                name = line.split(":", 1)[1].strip().strip('"')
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
                    desc = raw.strip('"')[:220]
            i += 1
    return name, desc, body


@app.get("/api/system/skills")
def system_skills():
    """内置 + 用户技能库列表（SKILL.md 的 name + description）。"""
    from camty.adapters.skill_lookup import SkillLookupAdapter, user_skills_dir

    user_root = user_skills_dir()
    try:
        user_root_resolved = user_root.resolve()
    except OSError:
        user_root_resolved = user_root
    items = []
    for root in SkillLookupAdapter()._roots():
        try:
            is_user_root = root.resolve() == user_root_resolved
        except OSError:
            is_user_root = False
        for d in sorted(root.iterdir()):
            md = d / "SKILL.md"
            if not d.is_dir() or not md.is_file():
                continue
            try:
                head = md.read_text(encoding="utf-8", errors="replace")[:4000]
            except OSError:
                head = ""
            name, desc, _ = _parse_skill_md(head, d.name)
            items.append({"name": name, "dir": d.name, "description": desc,
                          "user": bool(is_user_root and (d / ".user").exists())})
    return {"skills": items, "total": len(items)}


@app.get("/api/system/skills/{skill_dir}")
def system_skill_detail(skill_dir: str):
    """读取单个技能完整内容（控制台编辑用户技能用）。"""
    from camty.adapters.skill_lookup import SkillLookupAdapter, user_skills_dir

    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", skill_dir):
        raise HTTPException(400, "非法技能目录名")
    try:
        user_root = user_skills_dir().resolve()
    except OSError:
        user_root = user_skills_dir()
    for root in SkillLookupAdapter()._roots():
        d = root / skill_dir
        md = d / "SKILL.md"
        if d.is_dir() and md.is_file():
            try:
                text = md.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                raise HTTPException(400, f"读取技能失败: {exc}") from exc
            name, desc, body = _parse_skill_md(text, d.name)
            try:
                is_user = root.resolve() == user_root and (d / ".user").exists()
            except OSError:
                is_user = False
            return {"name": name, "dir": skill_dir, "description": desc,
                    "body": body, "user": bool(is_user)}
    raise HTTPException(404, f"技能不存在: {skill_dir}")


@app.post("/api/system/skills")
def save_user_skill(req: SkillRequest):
    """新增/更新用户技能（写入用户技能目录，不改动仓库内置技能）。"""
    from camty.adapters.skill_lookup import SkillLookupAdapter, user_skills_dir

    name = (req.name or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", name):
        raise HTTPException(400, "技能标识仅允许字母/数字/._-（以字母或数字开头，最长 64）")
    description = " ".join((req.description or "").split()).strip()
    body = (req.body or "").strip()
    if not description:
        raise HTTPException(400, "description 不能为空")
    root = user_skills_dir()
    target = root / name
    try:
        root_resolved = root.resolve()
    except OSError:
        root_resolved = root
    if not (target / ".user").exists():
        for other in SkillLookupAdapter()._roots():
            if other.resolve() == root_resolved:
                continue
            if (other / name / "SKILL.md").is_file():
                raise HTTPException(409, f"已存在同名内置技能: {name}")
    target.mkdir(parents=True, exist_ok=True)
    text = (
        "---\n"
        f"name: {name}\n"
        f"description: {json.dumps(description, ensure_ascii=False)}\n"
        "---\n\n"
        f"{body}\n"
    )
    (target / "SKILL.md").write_text(text, encoding="utf-8")
    (target / ".user").write_text("camty-console\n", encoding="utf-8")
    return {"status": "saved", "name": name, "dir": name}


@app.delete("/api/system/skills/{skill_dir}")
def delete_user_skill(skill_dir: str):
    """删除控制台创建的用户技能（内置技能不可删）。"""
    import shutil
    from camty.adapters.skill_lookup import user_skills_dir

    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", skill_dir):
        raise HTTPException(400, "非法技能目录名")
    root = user_skills_dir().resolve()
    target = (root / skill_dir).resolve()
    if target.parent != root or not target.is_dir():
        raise HTTPException(404, f"用户技能不存在: {skill_dir}")
    if not (target / ".user").is_file():
        raise HTTPException(400, "只能删除控制台创建的用户技能")
    shutil.rmtree(target)
    return {"status": "deleted", "dir": skill_dir}


@app.get("/api/system/tools")
def system_tools():
    """适配器/工具就绪清单（来自 registry 的 available()）+ 自定义工具映射。"""
    from camty.adapters.registry import REGISTRY
    from camty.tools import find_tool, load_custom_tools

    items = []
    for name, adapter in REGISTRY.items():
        try:
            avail = adapter.available()
        except Exception:  # noqa: BLE001 - 单个适配器探测失败不拖垮列表
            logging.exception("面板探测适配器可用性失败: %s", name)
            avail = False
        binary = getattr(adapter, "binary_name", name)
        items.append({
            "name": name,
            "tool": binary,
            "ready": avail,
            "path": find_tool(binary) or "",
            "description": (adapter.description or "")[:140],
        })
    ready = sum(1 for i in items if i["ready"])
    custom = [{"name": k, "path": v, "exists": Path(v).is_file()}
              for k, v in sorted(load_custom_tools().items())]
    return {"tools": items, "ready": ready, "total": len(items), "custom": custom}


@app.post("/api/system/tools")
def add_tool(req: CustomToolRequest):
    """注册自定义工具路径（面板可执行文件映射，优先级高于工具目录与 PATH）。"""
    from camty.tools import add_custom_tool

    try:
        item = add_custom_tool(req.name, req.path)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"status": "saved", **item}


@app.delete("/api/system/tools/{name}")
def remove_tool(name: str):
    from camty.tools import remove_custom_tool

    if not remove_custom_tool(name):
        raise HTTPException(404, f"自定义工具不存在: {name}")
    return {"status": "deleted", "name": name}


def _norm_whitelist_value(kind: str, value: str) -> tuple[str, str]:
    import ipaddress

    kind = (kind or "").strip().lower()
    raw = (value or "").strip()
    if not raw:
        raise HTTPException(400, "值不能为空")
    if kind in ("domain", "domains"):
        v = raw.lower().rstrip(".")
        pattern = (r"(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*"
                   r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
        if "://" in v or "/" in v or any(ch.isspace() for ch in v) or not re.fullmatch(pattern, v):
            raise HTTPException(400, f"域名格式不正确: {value}")
        return "domains", v
    if kind in ("cidr", "cidrs"):
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError as exc:
            raise HTTPException(400, f"网段格式不正确: {value}") from exc
        return "cidrs", str(net)
    if kind in ("ip", "ips"):
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError as exc:
            raise HTTPException(400, f"IP 格式不正确: {value}") from exc
        return "ips", str(addr)
    raise HTTPException(400, "kind 仅支持 domain / cidr / ip")


def _rebuild_scope(eng: Engagement) -> None:
    from camty.guardrail.scope import Scope

    eng.scope = Scope(eng.cfg.get("scope", {}))
    eng.ctx.scope = eng.scope


@app.get("/api/engagements/{name}/whitelist")
def get_whitelist(name: str):
    """范围白名单（deny-by-default）：交战 YAML scope + 面板追加项。"""
    eng = _engagement(name)
    scope = eng.cfg.get("scope", {}) or {}
    extra = eng.context.get("scope_extra") or {}
    return {
        "domains": list(scope.get("domains") or []),
        "cidrs": list(scope.get("cidrs") or []),
        "ips": list(scope.get("ips") or []),
        "extra": {k: list(extra.get(k) or []) for k in ("domains", "cidrs", "ips")},
    }


@app.post("/api/engagements/{name}/whitelist")
def add_whitelist(name: str, req: WhitelistRequest):
    eng = _engagement(name)
    key, val = _norm_whitelist_value(req.kind, req.value)
    scope = eng.cfg.setdefault("scope", {})
    current = list(scope.get(key) or [])
    if val in current:
        return {"status": "exists", "kind": key, "value": val}
    current.append(val)
    scope[key] = current
    extra = eng.context.setdefault("scope_extra", {})
    bucket = extra.setdefault(key, [])
    if val not in bucket:
        bucket.append(val)
    _rebuild_scope(eng)
    eng.audit.record("whitelist-add", {"kind": key, "value": val}, ok=True,
                     note=f"范围白名单新增 {key}: {val}")
    eng.save_state()
    return {"status": "added", "kind": key, "value": val}


@app.delete("/api/engagements/{name}/whitelist")
def remove_whitelist(name: str, kind: str, value: str):
    eng = _engagement(name)
    key, val = _norm_whitelist_value(kind, value)
    extra = eng.context.get("scope_extra") or {}
    bucket = extra.get(key) or []
    if val not in bucket:
        raise HTTPException(400, "该条目来自交战 YAML 配置，请在 yaml 中修改")
    extra[key] = [x for x in bucket if x != val]
    scope = eng.cfg.setdefault("scope", {})
    scope[key] = [x for x in (scope.get(key) or []) if x != val]
    _rebuild_scope(eng)
    eng.audit.record("whitelist-remove", {"kind": key, "value": val}, ok=True,
                     note=f"范围白名单移除 {key}: {val}")
    eng.save_state()
    return {"status": "removed", "kind": key, "value": val}


@app.get("/api/engagements/{name}/rules")
def engagement_rules(name: str):
    """拦截规则（内置 + 交战扩展 + 预授权）与最近拦截记录（审计中 ok=false 的条目）。"""
    from camty.guardrail import rules as rules_mod

    eng = _engagement(name)
    active = rules_mod.active_rules(eng.cfg)
    preauth = eng.context.get("preauth_rules", [])
    blocked = []
    for e in eng.audit.entries():
        if e.get("ok") is False:
            blocked.append({
                "ts": e.get("ts", ""), "adapter": e.get("adapter", ""),
                "note": str(e.get("note", ""))[:160],
            })
    return {
        "rules": [
            {"id": r["id"], "description": r.get("description", ""),
             "applies": list(r.get("applies", [])), "pattern": r.get("pattern", "")}
            for r in active
        ],
        "preauth": preauth,
        "blocked": blocked[-50:],
    }


@app.get("/api/system/notify")
def system_notify():
    """各交战的通知渠道配置（notify 段）。"""
    out = []
    for path in _list_configs():
        try:
            eng = _ENGAGEMENTS.get(path.stem) or Engagement(path)
            _ENGAGEMENTS[path.stem] = eng
            channels = eng.cfg.get("notify") or []
            if channels:
                out.append({
                    "name": eng.name,
                    "channels": [
                        {"type": str(c.get("type", "webhook")),
                         "url": str(c.get("url", ""))[:120],
                         "min_severity": c.get("min_severity", "high")}
                        for c in channels
                    ],
                })
        except Exception:  # noqa: BLE001 - 坏配置跳过
            logging.exception("面板读取通知配置失败: %s", path.stem)
            continue
    return {"engagements": out}


@app.get("/api/system/config")
def system_config():
    """面板运行配置（只读视图）：token 来源、vault 路径、端口、工作目录。"""
    return {
        "version": _camty_version(),
        "cwd": str(Path.cwd()),
        "vault": os.environ.get("CAMTY_VAULT", "keys.json"),
        "panel_token_source": "CAMTY_PANEL_TOKEN" if os.environ.get("CAMTY_PANEL_TOKEN") else "auto-generated",
        "panel_port_default": 47232,
        "engagements_dir": str(Path.cwd() / "engagements"),
    }


def _camty_version() -> str:
    try:
        from camty import __version__

        return __version__
    except Exception:  # noqa: BLE001
        logging.exception("面板读取版本号失败")
        return "?"


# ---- LLM 用量（ARTEX token 记账语义）----


class AskRequest(BaseModel):
    question: str


@app.post("/api/engagements/{name}/ask")
def ask_question(name: str, req: AskRequest):
    """侧问：只读快照问答，答案落 activity（不干扰跑动中的引擎）。"""
    from camty.agent.sidequestion import answer_question
    from camty.llm.router import LLMRouter

    eng = _engagement(name)
    if not req.question.strip():
        raise HTTPException(400, "问题不能为空")
    try:
        answer = answer_question(eng, LLMRouter(), req.question)
    except Exception as exc:  # noqa: BLE001 - LLM 未配置等给出可读错误
        logging.exception("面板侧问失败: %s", name)
        raise HTTPException(503, f"侧问失败: {exc}") from exc
    return {"answer": answer}


def _usage_log() -> UsageLog:
    vault = Path(os.environ.get("CAMTY_VAULT", "keys.json"))
    return UsageLog(vault.parent / "usage.jsonl")


@app.get("/api/usage")
def llm_usage(limit: int = 50):
    """LLM 调用聚合：按 provider 的调用数 / token / 错误数 + 最近记录。"""
    log = _usage_log()
    return {"totals": log.totals(), "recent": list(reversed(log.read(limit=limit)))}


# ---- SSE 活动流（ARTEX 实时流语义：轮询 activity 表推增量）----


@app.get("/api/engagements/{name}/events")
async def engagement_events(name: str, duration: float = 600, interval: float = 2.0):
    """text/event-stream：定期推 activity 增量 + 引擎/复测状态。

    duration：流的存活秒数（默认 600，防止僵尸连接；EventSource 会自动重连）。
    """
    import time as _time

    eng = _engagement(name)

    async def stream():
        started = _time.monotonic()
        last_activity_id = 0
        last_state: dict = {}
        while _time.monotonic() - started <= max(duration, 0.1):
            rows = [r for r in eng.db.load_activity(limit=50) if r["id"] > last_activity_id]
            if rows:
                last_activity_id = rows[-1]["id"]
            state = {"engine": _ENGINE_STATE.get(name, {}).get("status", "idle"),
                     "retest": _RETEST_STATE.get(name, {}).get("status", "idle")}
            payload = {"activity": rows, "state": state}
            if state != last_state or rows:
                yield f"data: {json.dumps(payload, ensure_ascii=False, default=str)}\n\n"
            last_state = state
            await asyncio.sleep(max(interval, 0.05))

    return StreamingResponse(stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache",
                                      "X-Accel-Buffering": "no"})


# ---- 只读明细 ----


@app.get("/api/engagements/{name}/ledger")
def get_ledger(name: str):
    eng = _engagement(name)
    return {"findings": [asdict(f) for f in eng.ledger.findings],
            "lineage": eng.ledger.lineage_summary()}


@app.get("/api/engagements/{name}/assets")
def get_assets(name: str):
    eng = _engagement(name)
    return {"coverage": eng.assets.coverage(), "tree": eng.assets.tree()}


@app.get("/api/engagements/{name}/graph")
def get_graph(name: str):
    return ExplorationGraph(_engagement(name)).graph()


@app.get("/api/engagements/{name}/todolist")
def get_todolist(name: str):
    return {"items": Todolist(_engagement(name)).items()}


@app.get("/api/engagements/{name}/activity")
def get_activity(name: str, tail: int = 100):
    return {"entries": _engagement(name).db.load_activity(limit=tail)}


@app.get("/api/engagements/{name}/traffic")
def get_traffic(name: str):
    return _traffic_stats(_engagement(name))


@app.get("/api/engagements/{name}/traffic/entries")
def get_traffic_entries(name: str, offset: int = 0, limit: int = 50):
    """流量回放：逐条请求/响应查看（JSONL 分页）。"""
    eng = _engagement(name)
    log = eng.dir / "traffic" / "traffic.jsonl"
    if not log.exists():
        return {"entries": [], "total": 0}
    entries = []
    for line in log.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return {"total": len(entries), "entries": entries[offset:offset + limit]}


@app.get("/api/engagements/{name}/audit")
def get_audit(name: str, tail: int = 50):
    eng = _engagement(name)
    return {"entries": eng.audit.entries()[-tail:]}


# ---- 预授权（审批队列：比赛场景一键放行，审计留痕） ----


@app.get("/api/engagements/{name}/preauth")
def list_preauth(name: str):
    eng = _engagement(name)
    return {"rules": eng.context.get("preauth_rules", [])}


@app.post("/api/engagements/{name}/preauth")
def add_preauth(name: str, req: PreauthRequest):
    from camty.guardrail import preauth

    eng = _engagement(name)
    rule = preauth.add_rule(eng, req.adapter, req.pattern, req.note)
    return {"status": "added", "rule": rule}


@app.delete("/api/engagements/{name}/preauth")
def clear_preauth(name: str):
    from camty.guardrail import preauth

    eng = _engagement(name)
    n = preauth.clear_rules(eng)
    return {"status": "cleared", "rules": n}


@app.get("/api/engagements/{name}/report", response_class=HTMLResponse)
def get_report(name: str):
    eng = _engagement(name)
    return HTMLResponse(Path(write_report(eng)).read_text(encoding="utf-8"))


# ---- 面板 HTML/JS 模板见 camty/api/ui.py ----


class LoginRequest(BaseModel):
    token: str = ""


@app.post("/api/login")
def api_login(req: LoginRequest):
    """校验面板 token（/api/login 本身免鉴权，是登录入口）。"""
    supplied = (req.token or "").strip()
    token = _panel_token()
    if not supplied or not hmac.compare_digest(supplied.encode("utf-8"), token.encode("utf-8")):
        raise HTTPException(401, "令牌不正确")
    return {"ok": True}


@app.get("/login", response_class=HTMLResponse)
def login_page():
    return HTMLResponse(_LOGIN_PAGE)


@app.get("/", response_class=HTMLResponse)
def index():
    return HTMLResponse(_PAGE)


# ---- 平台扩展 API（Agent/MCP/通知/任务管理/工作空间/对话/LLM 录制/资产同步/拦截规则）----
from camty.api.platform_api import register as _register_platform_api  # noqa: E402

_register_platform_api(app, sys.modules[__name__])
