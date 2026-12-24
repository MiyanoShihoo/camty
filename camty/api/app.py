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

app = FastAPI(title="Camty", version="0.4.0")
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
            from camty.llm.router import LLMRouter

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
    """LLM provider 列表（密钥脱敏）+ 角色路由 + 用量聚合。"""
    from camty.llm.router import LLMRouter, ROLES

    out = {"roles": list(ROLES), "providers": [], "error": ""}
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


@app.get("/api/system/skills")
def system_skills():
    """内置技能库列表（skills/*/SKILL.md 的 name + description）。"""
    from camty.adapters.skill_lookup import SkillLookupAdapter

    items = []
    for root in SkillLookupAdapter()._roots():
        for d in sorted(root.iterdir()):
            md = d / "SKILL.md"
            if not d.is_dir() or not md.is_file():
                continue
            name, desc = d.name, ""
            try:
                head = md.read_text(encoding="utf-8", errors="replace")[:2000]
            except OSError:
                head = ""
            lines = head.splitlines()
            if lines and lines[0].strip() == "---":
                for line in lines[1:]:
                    if line.strip() == "---":
                        break
                    if line.startswith("name:"):
                        name = line.split(":", 1)[1].strip().strip('"')
                    elif line.startswith("description:"):
                        desc = line.split(":", 1)[1].strip().strip('"')[:220]
            items.append({"name": name, "dir": d.name, "description": desc})
    return {"skills": items, "total": len(items)}


@app.get("/api/system/tools")
def system_tools():
    """适配器/工具就绪清单（来自 registry 的 available()）。"""
    from camty.adapters.registry import REGISTRY
    from camty.tools import find_tool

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
    return {"tools": items, "ready": ready, "total": len(items)}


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


# ---- 内嵌单页 UI ----

_PAGE = """<!doctype html><html lang="zh"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="object-src 'none'; base-uri 'none'; frame-ancestors 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Camty 控制台</title><style>
:root{--bg:#0a0c11;--side:#0e1118;--panel:#12161f;--panel-2:#171c28;--border:#1f2636;--border-2:#2a3347;--text:#e7eaf1;--muted:#8a93a8;--dim:#5f677b;--accent:#e5484d;--accent-2:#ff6369;--ok:#2ecc71;--warn:#e67e22}
*{box-sizing:border-box}
html,body{height:100%}
body{margin:0;font-family:'Inter','Segoe UI',system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--text);-webkit-font-smoothing:antialiased}
.shell{display:flex;min-height:100vh}
.sidebar{position:sticky;top:0;height:100vh;flex:0 0 224px;display:flex;flex-direction:column;background:var(--side);border-right:1px solid var(--border);padding:16px 10px 12px;overflow-y:auto}
.brand{display:flex;flex-direction:column;align-items:flex-start;gap:7px;padding:2px 8px 14px;border-bottom:1px solid var(--border);margin-bottom:10px;overflow:hidden}
.brand-logo{margin:0;padding:0;background:none;border:0;overflow:hidden;max-height:none;font-family:'Cascadia Code',Consolas,monospace;font-size:9.5px;line-height:1.12;color:var(--accent);white-space:pre;letter-spacing:0;flex:0 0 auto}
.brand b{display:block;font-size:12.5px;letter-spacing:.14em}
.brand span{display:block;font-size:10px;color:var(--dim);margin-top:2px}
.nav-group{margin-bottom:10px}
.nav-label{font-size:10.5px;color:var(--dim);letter-spacing:.12em;padding:6px 10px 4px;text-transform:uppercase}
nav{display:flex;flex-direction:column;gap:1px}
nav button{display:flex;align-items:center;gap:9px;width:100%;background:transparent;border:0;color:var(--muted);font-size:12.5px;font-family:inherit;text-align:left;padding:7px 10px;border-radius:7px;cursor:pointer;transition:.12s}
nav button i{font-style:normal;width:15px;text-align:center;font-size:12px;opacity:.85}
nav button:hover{background:var(--panel);color:var(--text)}
nav button.active{background:rgba(229,72,77,.13);color:#ff9a9d}
nav button.active i{color:var(--accent-2)}
.side-foot{border-top:1px solid var(--border);padding-top:10px;margin-top:auto;display:flex;flex-direction:column;gap:8px}
.engine-pill{font-size:11.5px;color:var(--muted);display:flex;align-items:center;gap:7px;padding:2px 8px}
.engine-pill .dot{width:7px;height:7px;border-radius:50%;background:var(--dim)}
.engine-pill.running .dot{background:var(--ok);box-shadow:0 0 8px rgba(46,204,113,.7)}
.engine-pill.error .dot{background:var(--accent)}
.ghost{background:transparent;border:1px solid var(--border);color:var(--muted);font-size:12px;font-family:inherit;padding:7px 10px;border-radius:8px;cursor:pointer;transition:.12s}
.ghost:hover{border-color:var(--border-2);color:var(--text)}
.main-wrap{flex:1;min-width:0;display:flex;flex-direction:column}
.topbar{position:sticky;top:0;z-index:5;display:flex;align-items:center;gap:12px;padding:11px 22px;background:rgba(10,12,17,.88);backdrop-filter:blur(8px);border-bottom:1px solid var(--border)}
.eng-pick{display:flex;align-items:center;gap:8px}
.eng-pick label{font-size:11.5px;color:var(--dim);letter-spacing:.06em}
select{background:var(--panel);color:var(--text);border:1px solid var(--border);padding:7px 10px;border-radius:8px;font-size:12.5px;font-family:inherit;max-width:320px;outline:none}
select:focus{border-color:rgba(229,72,77,.6)}
.top-actions{margin-left:auto;display:flex;align-items:center;gap:8px}
#steerInput{width:230px;background:var(--panel);color:var(--text);border:1px solid var(--border);padding:7px 11px;border-radius:8px;font-size:12.5px;font-family:inherit;outline:none}
#steerInput:focus{border-color:rgba(229,72,77,.6)}
.primary{background:var(--accent);border:0;color:#fff;font-size:12.5px;font-weight:600;font-family:inherit;padding:7px 14px;border-radius:8px;cursor:pointer;transition:.12s}
.primary:hover{background:var(--accent-2)}
.primary:disabled{opacity:.55;cursor:not-allowed}
main{padding:20px 22px;display:grid;gap:16px;align-content:start}
.card{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:15px 18px}
.card h2{margin:0 0 12px;font-size:13px;font-weight:600;color:#aeb7cb;letter-spacing:.03em;display:flex;align-items:center;gap:8px}
.card h2 .count{font-size:11px;color:var(--dim);font-weight:500;background:var(--panel-2);border:1px solid var(--border);border-radius:999px;padding:1px 8px}
.stat-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:14px}
.stat{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:14px 16px}
.stat .k{font-size:11.5px;color:var(--dim);letter-spacing:.05em;margin-bottom:6px}
.stat .v{font-size:24px;font-weight:650;letter-spacing:-.01em}
.stat .s{font-size:11.5px;color:var(--muted);margin-top:3px}
.grid2{display:grid;grid-template-columns:1.25fr 1fr;gap:16px}
.grid2.eq{grid-template-columns:1fr 1fr}
.grid3{display:grid;grid-template-columns:repeat(3,1fr);gap:14px}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th,td{border-bottom:1px solid var(--border);padding:8px 8px;text-align:left;vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:11.5px;letter-spacing:.04em;text-transform:uppercase}
tr:last-child td{border-bottom:0}
tbody tr:hover{background:rgba(255,255,255,.02)}
.badge{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11px;font-weight:600;color:#fff}
.high{background:#e74c3c}.critical{background:#c0392b}.medium{background:#e67e22}.low{background:#f39c12}.info{background:#7f8c8d}
.pill{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11px;background:var(--panel-2);border:1px solid var(--border);color:var(--muted);white-space:nowrap}
.pill.ok{color:#7fe0a8;border-color:rgba(46,204,113,.35)}
.pill.bad{color:#ff9a9d;border-color:rgba(229,72,77,.35)}
pre{font-family:'Cascadia Code',Consolas,monospace;font-size:12px;white-space:pre-wrap;word-break:break-word;background:#0b0e14;border:1px solid var(--border);padding:10px 12px;border-radius:8px;margin:0;max-height:420px;overflow:auto}
code{font-family:'Cascadia Code',Consolas,monospace;font-size:11px;color:#c8cfdd}
#toast{position:fixed;bottom:22px;right:22px;z-index:20;background:#1c2230;border:1px solid var(--border-2);color:var(--text);padding:10px 15px;border-radius:9px;font-size:12.5px;display:none;box-shadow:0 8px 30px rgba(0,0,0,.4)}
.muted{color:var(--muted)}
.empty{color:var(--dim);font-size:12.5px;padding:10px 2px}
.ask-box{display:flex;gap:8px}
.ask-box input,.note-box input{flex:1;background:var(--panel-2);color:var(--text);border:1px solid var(--border);padding:8px 11px;border-radius:8px;font-size:12.5px;font-family:inherit;outline:none}
.ask-box input:focus,.note-box input:focus{border-color:rgba(229,72,77,.6)}
.note-box{display:flex;gap:8px;margin-bottom:10px}
.live-item{font-size:12px;color:var(--muted);padding:4px 0;border-bottom:1px dashed var(--border)}
.live-item:last-child{border-bottom:0}
.chat-msg{border:1px solid var(--border);border-radius:10px;padding:10px 12px;margin-bottom:10px;background:var(--panel-2)}
.chat-msg .q{font-size:12px;color:var(--accent-2);margin-bottom:5px}
.chat-msg .a{font-size:13px;white-space:pre-wrap;line-height:1.55}
.kv{display:grid;grid-template-columns:160px 1fr;gap:6px 12px;font-size:12.5px}
.kv dt{color:var(--dim)}
.kv dd{margin:0;word-break:break-all}
.tool-card{background:var(--panel-2);border:1px solid var(--border);border-radius:9px;padding:9px 11px;font-size:12px}
.tool-card b{display:block;font-size:12.5px;margin-bottom:2px}
.tool-card .p{color:var(--dim);font-size:11px;word-break:break-all;margin-top:3px}
.tool-card .d{color:var(--muted);font-size:11px;margin-top:4px}
.skill-card{background:var(--panel-2);border:1px solid var(--border);border-radius:9px;padding:9px 11px}
.skill-card b{display:block;font-size:12.5px;margin-bottom:3px;color:#ff9a9d}
.skill-card span{font-size:11px;color:var(--muted);line-height:1.45;display:block}
.inline-form{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:10px}
.inline-form input,.inline-form select{background:var(--panel-2);color:var(--text);border:1px solid var(--border);padding:7px 10px;border-radius:8px;font-size:12.5px;font-family:inherit;outline:none}
@media (max-width:1100px){.stat-grid{grid-template-columns:repeat(2,1fr)}.grid2,.grid2.eq{grid-template-columns:1fr}.grid3{grid-template-columns:1fr}}
@media (max-width:860px){.sidebar{display:none}#steerInput{width:150px}}
</style></head><body>
<div class="shell">
  <aside class="sidebar">
    <div class="brand">
      <pre class="brand-logo">▄▀▀▀▄ ▄▀▀▀▄ █▄ ▄█ ▀▀█▀▀ █   █
█     █▄▄▄█ █ █ █   █    ▀▄▀
█   ▄ █   █ █   █   █     █
 ▀▀▀  ▀   ▀ ▀   ▀   ▀     ▀</pre>
      <div><b>CAMTY</b><span>红队交战工作台</span></div>
    </div>
    <div class="nav-group">
      <div class="nav-label">功能</div>
      <nav id="nav">
        <button data-tab="dash" class="active"><i>◈</i>仪表盘</button>
        <button data-tab="chat"><i>◍</i>对话</button>
        <button data-tab="tasks"><i>◎</i>任务</button>
        <button data-tab="findings"><i>◉</i>发现</button>
        <button data-tab="traffic"><i>⇄</i>流量</button>
        <button data-tab="commands"><i>▣</i>工具执行</button>
        <button data-tab="assets"><i>⬡</i>资产</button>
        <button data-tab="graph"><i>✦</i>探索图</button>
        <button data-tab="blackboard"><i>▤</i>黑板</button>
      </nav>
    </div>
    <div class="nav-group">
      <div class="nav-label">系统</div>
      <nav id="nav-sys">
        <button data-tab="llm"><i>◔</i>LLM</button>
        <button data-tab="skills"><i>✧</i>Skill</button>
        <button data-tab="tools"><i>⚒</i>工具</button>
        <button data-tab="notify"><i>⚑</i>通知推送</button>
        <button data-tab="rules"><i>⛨</i>拦截规则</button>
        <button data-tab="approvals"><i>✓</i>审批记录</button>
        <button data-tab="logs"><i>≡</i>日志</button>
        <button data-tab="config"><i>⚙</i>系统配置</button>
      </nav>
    </div>
    <div class="side-foot">
      <div class="engine-pill" id="enginePill"><span class="dot"></span><span id="enginePillText">引擎 idle</span></div>
      <button class="ghost" id="logoutBtn">退出登录</button>
    </div>
  </aside>
  <div class="main-wrap">
    <header class="topbar">
      <div class="eng-pick"><label>交战</label><select id="engSel"></select></div>
      <div class="top-actions">
        <input id="steerInput" placeholder="跑动中转向指令（人在环路）…">
        <button class="primary" id="engineBtn">▶ 启动引擎</button>
      </div>
    </header>
    <main id="main"></main>
  </div>
</div>
<div id="toast"></div>
<script>
let eng = '';
let evtSource = null;
const $ = s => document.querySelector(s);
function esc(v){
  return String(v == null ? '' : v).replace(/[&<>"']/g,
    c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function engURL(p){ return '/api/engagements/' + encodeURIComponent(eng) + p; }
function logout(){
  sessionStorage.removeItem('camty_token');
  location.replace('/login');
}
async function api(path, opts){
  opts = opts || {};
  opts.headers = Object.assign({}, opts.headers || {});
  const token = sessionStorage.getItem('camty_token') || '';
  if (token) opts.headers['Authorization'] = 'Bearer ' + token;
  const r = await fetch(path, opts);
  if (r.status === 401){ logout(); throw new Error('unauthorized'); }
  return r.json();
}
async function loadEngs(){
  const list = await api('/api/engagements');
  $('#engSel').innerHTML = (list||[]).map(e=>`<option>${esc(e.name)}</option>`).join('');
  eng = $('#engSel').value || '';
}
$('#engSel').onchange = () => { eng = $('#engSel').value; render(); };
$('#logoutBtn').onclick = logout;
document.querySelectorAll('nav button').forEach(b => b.onclick = () => {
  document.querySelectorAll('nav button').forEach(x=>x.classList.remove('active'));
  b.classList.add('active'); render();
});
function sev(s){ s = esc(s); return `<span class="badge ${s}">${s}</span>`; }  // esc 内移：调用点漏包也不再裸插
function toast(msg){ const box=$('#toast'); box.textContent=msg; box.style.display='block'; setTimeout(()=>box.style.display='none', 3000); }
function setEnginePill(state){
  const pill = $('#enginePill'); if (!pill) return;
  pill.classList.remove('running','error');
  if (state==='running') pill.classList.add('running');
  if (state==='error') pill.classList.add('error');
  const t = $('#enginePillText'); if (t) t.textContent = '引擎 ' + (state||'idle');
}
function activeTab(){ return document.querySelector('nav button.active').dataset.tab; }
async function render(){
  const tab = activeTab();
  const main = $('#main');
  if(tab==='dash'){
    if(!eng) return;
    const d = await api(engURL('/dashboard'));
    setEnginePill(d.engine.status||'idle');
    const findingRows = (d.findings||[]).slice(0,15).map(f=>`<tr><td>${esc(f.id)}</td><td>${sev(f.severity)}</td>
        <td>${esc(f.target)}</td><td>${esc(f.detail)}</td><td>${esc(f.verified?'✓':'—')}</td></tr>`).join('');
    const assetRows = Object.entries(d.assets.by_kind||{}).map(([k,v])=>`<tr><td>${esc(k)}</td><td>${esc(v.total)}</td><td>${esc(v.tested)}</td></tr>`).join('');
    const todoRows = (d.todolist||[]).map(t=>`<tr><td>${esc(t.item_id)}</td><td>${esc(t.status)}</td><td>${esc(t.title)}</td><td>${esc((t.depends_on||[]).join(','))}</td></tr>`).join('');
    const cov = d.assets.coverage || {};
    main.innerHTML = `
    <div class="stat-grid">
      <div class="stat"><div class="k">发现</div><div class="v">${esc(d.findings.length)}</div><div class="s">证据台账条目</div></div>
      <div class="stat"><div class="k">资产覆盖</div><div class="v">${esc(cov.tested||0)}/${esc(cov.total||0)}</div><div class="s">已测 / 总数</div></div>
      <div class="stat"><div class="k">流量</div><div class="v">${esc(d.traffic.requests)}</div><div class="s">${esc(Object.keys(d.traffic.hosts||{}).length)} 台主机</div></div>
      <div class="stat"><div class="k">引擎</div><div class="v">${esc(d.engine.status||'idle')}</div><div class="s">复测 ${esc(d.retest.status||'idle')}</div></div>
    </div>
    <div class="grid2">
      <div class="card"><h2>发现 <span class="count">${esc(d.findings.length)}</span></h2>
        <table><tr><th>ID</th><th>级别</th><th>目标</th><th>详情</th><th>验证</th></tr>
        ${findingRows}</table></div>
      <div class="card"><h2>资产覆盖</h2>
        <table><tr><th>类型</th><th>总数</th><th>已测</th></tr>
        ${assetRows}
        </table>
        <h2 style="margin-top:16px">血缘链</h2><pre>${esc(d.lineage||'（无）')}</pre></div>
    </div>
    <div class="card"><h2>任务 <span class="count">todolist</span></h2>
      <table><tr><th>ID</th><th>状态</th><th>步骤</th><th>前置</th></tr>
      ${todoRows}</table></div>
    <div class="card"><h2>实时活动流 <span class="count">SSE</span></h2>
      <div id="live-activity"></div></div>`;
  } else if(tab==='chat'){
    if(!eng) return;
    const d = await api(engURL('/activity?tail=300'));
    const sideRows = (d.entries||[]).filter(a=>a.tool==='side-question').reverse().map(a=>{
      let q = '';
      try { q = JSON.parse(a.args_digest||'{}').question || ''; } catch(e) { q = a.args_digest || ''; }
      return `<div class="chat-msg"><div class="q">${esc(q)}</div><div class="a">${esc(a.result_digest||'')}</div></div>`;
    }).join('');
    main.innerHTML = `<div class="card"><h2>侧问 <span class="count">跑动中提问，只读不干扰主流程</span></h2>
      <div class="ask-box">
      <input id="askInput" placeholder="问点什么…如「现在最严重的发现是什么」">
      <button class="primary" id="askBtn">提问</button></div>
      <div id="ask-answer" style="margin-top:8px;white-space:pre-wrap;font-size:13px"></div></div>
    <div class="card"><h2>问答记录 <span class="count">${esc((d.entries||[]).filter(a=>a.tool==='side-question').length)}</span></h2>
      ${sideRows || '<div class="empty">（暂无问答）</div>'}</div>`;
    const doAsk = async () => {
      const q = (document.getElementById('askInput').value||'').trim(); if (!q) return;
      document.getElementById('ask-answer').textContent = '思考中…';
      const r = await api(engURL('/ask'), {method:'POST',
        headers:{'Content-Type':'application/json'}, body:JSON.stringify({question: q})});
      document.getElementById('ask-answer').textContent = r.answer || r.detail || '（无回答）';
    };
    document.getElementById('askBtn').onclick = doAsk;
    document.getElementById('askInput').onkeydown = ev => { if (ev.key==='Enter') doAsk(); };
  } else if(tab==='tasks'){
    if(!eng) return;
    const d = await api(engURL('/todolist'));
    const todoRows = (d.items||[]).map(t=>`<tr><td>${esc(t.item_id)}</td><td>${esc(t.status)}</td><td>${esc(t.title)}</td>
      <td>${esc((t.depends_on||[]).join(','))}</td><td>${esc(t.intent_id||'')}</td><td>${esc(t.note||'')}</td></tr>`).join('');
    main.innerHTML = `<div class="card"><h2>任务 <span class="count">${esc((d.items||[]).length)}</span></h2>
      <table><tr><th>ID</th><th>状态</th><th>步骤</th><th>前置</th><th>意图</th><th>备注</th></tr>
      ${todoRows}</table></div>`;
  } else if(tab==='findings'){
    if(!eng) return;
    const [d, rt] = await Promise.all([
      api(engURL('/ledger')),
      api(engURL('/retests'))]);
    const session = rt.session || {status:'idle'};
    let retestLine = '';
    if (session.status==='running') retestLine = '复测进行中（' + (session.finding_id||'') + '）…';
    else if (session.status==='error') retestLine = '复测失败：' + (session.error||'');
    else if (session.result) retestLine = '最近复测 [' + session.result.verdict + '] ' + session.result.finding_id + ': ' + (session.result.summary||'');
    const findingRows = (d.findings||[]).map(f=>`<tr><td>${esc(f.id)}</td><td>${esc(f.kind)}</td><td>${sev(f.severity)}</td>
      <td>${esc(f.target)}</td><td>${esc(f.detail)}</td><td>${esc((f.derived_from||[]).join('←'))}</td>
      <td>${esc(f.verified?'✓':'—')}</td>
      <td>${f.disposal==='fixed' ? '<span style="color:#2ecc71">已修复</span>' : '开放'}</td>
      <td><code>${esc(f.evidence||'')}</code></td>
      <td><button class="primary" data-retest="${esc(f.id)}" ${esc(session.status==='running'?'disabled':'')}>复测</button></td></tr>`).join('');
    const recordRows = (rt.records||[]).map(r=>`<tr><td>${esc(r.id)}</td><td>${esc(r.created_ts)}</td><td>${esc(r.finding_id)}</td>
      <td>${r.verdict==='fixed' ? '<span style="color:#2ecc71">已修复</span>' : r.verdict==='reproduced' ? '<span style="color:#e74c3c">仍可复现</span>' : '无法确认'}</td>
      <td>${esc((r.summary||'').slice(0,120))}</td></tr>`).join('') || '<tr><td colspan="5">（暂无）</td></tr>';
    main.innerHTML = `<div class="card"><h2>发现 <span class="count">${esc((d.findings||[]).length)}</span></h2>
      <p id="retest-status" class="muted" style="font-size:12px">${esc(retestLine)}</p>
      <table><tr><th>ID</th><th>类型</th><th>级别</th><th>目标</th><th>详情</th><th>血缘</th><th>验证</th><th>处置</th><th>证据</th><th></th></tr>
      ${findingRows}</table></div>
    <div class="card"><h2>复测历史 <span class="count">${esc((rt.records||[]).length)}</span></h2>
      <table><tr><th>#</th><th>时间</th><th>漏洞</th><th>结论</th><th>总结</th></tr>
      ${recordRows}</table></div>`;
    document.querySelectorAll('button[data-retest]').forEach(b => b.onclick = async () => {
      const note = prompt('复测补充说明（可空）：') ?? '';
      await api(engURL('/retest'), {method:'POST',
        headers:{'Content-Type':'application/json'},
        body: JSON.stringify({finding_id: b.dataset.retest, note})});
      toast('复测已启动: ' + b.dataset.retest);
      render();
    });
    if(session.status==='running'){ setTimeout(render, 5000); }
  } else if(tab==='traffic'){
    if(!eng) return;
    const d = await api(engURL('/traffic/entries?offset=0&limit=100'));
    const trafficRows = (d.entries||[]).map((e,i)=>`<tr data-i="${esc(i)}"><td>${esc(e.ts||'')}</td><td>${esc(e.host||'')}</td>
      <td>${esc(e.method||'')}</td><td style="max-width:220px;overflow:hidden">${esc((e.path||'').slice(0,40))}</td>
      <td>${esc(e.status??'')}</td><td>${esc(e.resp_bytes??'')}</td></tr>`).join('');
    main.innerHTML = `<div class="card"><h2>流量 <span class="count">${esc(d.total||0)}</span></h2>
      <table><tr><th>时间</th><th>主机</th><th>方法</th><th>路径</th><th>状态</th><th>字节</th></tr>${trafficRows}</table>
      <div id="traffic-detail" style="margin-top:10px"></div></div>`;
    document.querySelectorAll('table tr[data-i]').forEach(tr => tr.onclick = () => {
      const e = d.entries[+tr.dataset.i];
      document.getElementById('traffic-detail').innerHTML =
        `<h2 style="color:#ff8b8f">请求</h2><pre>${esc(JSON.stringify(e.req_headers||{},null,1))}
${esc((e.req_body||'').slice(0,2000))}</pre>`+
        `<h2 style="color:#ff8b8f;margin-top:10px">响应 ${esc(e.status)}</h2><pre>${esc(JSON.stringify(e.resp_headers||{},null,1))}
${esc((e.resp_body||'').slice(0,3000))}</pre>`;
    });
  } else if(tab==='commands'){
    if(!eng) return;
    const d = await api(engURL('/activity?tail=300'));
    const rows = (d.entries||[]).filter(a=>a.tool!=='side-question').map(a=>`<tr><td>${esc(a.id)}</td><td>${esc(a.node_id||'')}</td><td>${esc(a.step)}</td>
      <td>${esc(a.tool)}</td><td style="font-size:12px">${esc((a.result_digest||'').slice(0,160))}</td><td>${esc(a.ts||'')}</td></tr>`).join('');
    main.innerHTML = `<div class="card"><h2>工具执行 <span class="count">${esc((d.entries||[]).filter(a=>a.tool!=='side-question').length)}</span></h2>
      <table><tr><th>#</th><th>意图</th><th>步</th><th>工具</th><th>结果摘要</th><th>时间</th></tr>
      ${rows}</table></div>`;
  } else if(tab==='assets'){
    if(!eng) return;
    const d = await api(engURL('/assets'));
    const row = a => `<tr><td>${esc(a.kind)}</td><td>${esc(a.value)}</td><td>${esc(a.tested?'✓ 已测':'○ 未测')}</td><td>${esc(a.source||'')}</td></tr>`;
    const assetTreeRows = (d.tree||[]).flatMap(t=>[row(t),...(t.children||[]).flatMap(c=>[row(c),...(c.children||[]).map(g=>row(g))])]).join('');
    main.innerHTML = `<div class="grid2 eq">
      <div class="card"><h2>覆盖图 <span class="count">${esc(d.coverage.tested||0)}/${esc(d.coverage.total||0)}</span></h2>
        <canvas id="fdg" width="720" height="480" style="background:#0b0e14;border:1px solid #1f2636;border-radius:8px;width:100%"></canvas>
        <div id="fdg-detail" class="muted" style="margin-top:8px;font-size:12px"></div></div>
      <div class="card"><h2>资产表</h2>
      <table><tr><th>类型</th><th>值</th><th>状态</th><th>来源</th></tr>
      ${assetTreeRows}</table></div></div>`;
    renderFDG(d.tree);
  } else if(tab==='graph'){
    if(!eng) return;
    const d = await api(engURL('/graph'));
    const nodeRows = (d.nodes||[]).map(n=>`<tr><td>${esc(n.node_id)}</td><td>${esc(n.kind)}</td><td>${esc(n.status)}</td><td>${esc(n.title)}</td><td>${esc(n.updated_ts||'')}</td></tr>`).join('');
    const edgeRows = (d.edges||[]).map(e=>`<tr><td>${esc(e.src)}</td><td>${esc(e.relation)}</td><td>${esc(e.dst)}</td></tr>`).join('');
    main.innerHTML = `<div class="card"><h2>探索图 <span class="count">${esc((d.nodes||[]).length)} 节点 / ${esc((d.edges||[]).length)} 边</span></h2>
      <table><tr><th>节点</th><th>类型</th><th>状态</th><th>标题</th><th>时间</th></tr>
      ${nodeRows}</table>
      <h2 style="margin-top:16px">血缘边</h2>
      <table><tr><th>源</th><th>关系</th><th>目标</th></tr>
      ${edgeRows}</table></div>`;
  } else if(tab==='blackboard'){
    if(!eng) return;
    const d = await api(engURL('/blackboard?limit=100'));
    const noteRows = (d.notes||[]).map(n=>`<tr><td>${esc(n.id)}</td><td>${esc(n.kind)}</td><td>${esc(n.note)}</td><td>${esc(n.source||'')}</td><td>${esc(n.created_ts||'')}</td></tr>`).join('');
    main.innerHTML = `<div class="card"><h2>黑板 <span class="count">跨唤醒/跨 worker 的持久观察</span></h2>
      <div class="note-box">
        <select id="noteKind"><option value="operator">operator</option><option value="note">note</option><option value="hint">hint</option></select>
        <input id="noteInput" placeholder="写入一条观察，planner/worker 下一轮继承…">
        <button class="primary" id="noteBtn">写入</button>
      </div>
      <table><tr><th>#</th><th>类型</th><th>备注</th><th>来源</th><th>时间</th></tr>
      ${noteRows || '<tr><td colspan="5">（暂无）</td></tr>'}</table></div>`;
    document.getElementById('noteBtn').onclick = async () => {
      const note = (document.getElementById('noteInput').value||'').trim(); if (!note) return;
      const kind = document.getElementById('noteKind').value;
      const r = await api(engURL('/blackboard'), {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({kind, note})});
      toast('已写入: #' + (r.id || ''));
      render();
    };
  } else if(tab==='llm'){
    const [sys, usage] = await Promise.all([api('/api/system/llm'), api('/api/usage?limit=30')]);
    const t = usage.totals || {};
    const providerCards = (sys.providers||[]).map(p=>`<div class="tool-card"><b>${esc(p.name)} <span class="pill">${esc(p.kind)}</span></b>
      <div class="d">${esc(p.base_url)}</div>
      <div class="p">key ${esc(p.masked_key)} · decide ${esc(p.role_models.decide||'')}</div></div>`).join('') || `<div class="empty">${esc(sys.error || '未配置 provider')}</div>`;
    const providerRows = Object.entries(t.by_provider||{}).map(([p,v])=>`<tr><td>${esc(p)}</td><td>${esc(v.calls)}</td>
      <td>${esc(v.errors)}</td><td>${esc((v.prompt_tokens||0).toLocaleString())}</td><td>${esc((v.completion_tokens||0).toLocaleString())}</td></tr>`).join('') || '<tr><td colspan="5">（暂无调用）</td></tr>';
    const recentRows = (usage.recent||[]).map(r=>`<tr><td>${esc(r.ts)}</td><td>${esc(r.role)}</td><td>${esc(r.provider)}/${esc(r.model)}</td>
      <td>${esc(r.prompt_tokens)}/${esc(r.completion_tokens)}</td><td>${esc(r.ok ? '✓' : '✗ ' + (r.error||'').slice(0,40))}</td></tr>`).join('') || '<tr><td colspan="5">（暂无）</td></tr>';
    main.innerHTML = `<div class="card"><h2>LLM Provider <span class="count">${esc((sys.providers||[]).length)} 个</span></h2>
      <div class="grid3">${providerCards}</div></div>
    <div class="card"><h2>用量 <span class="count">${esc(t.calls||0)} 次调用</span></h2>
      <p class="muted" style="font-size:12.5px">调用 ${esc(t.calls||0)} 次（失败 ${esc(t.errors||0)}）· prompt ${esc((t.prompt_tokens||0).toLocaleString())} tok · completion ${esc((t.completion_tokens||0).toLocaleString())} tok</p>
      <table><tr><th>Provider</th><th>调用</th><th>失败</th><th>prompt tok</th><th>completion tok</th></tr>
      ${providerRows}</table></div>
    <div class="card"><h2>最近调用</h2>
      <table><tr><th>时间</th><th>角色</th><th>provider/模型</th><th>token（p/c）</th><th>状态</th></tr>
      ${recentRows}</table></div>`;
  } else if(tab==='skills'){
    const d = await api('/api/system/skills');
    const cards = (d.skills||[]).map(s=>`<div class="skill-card"><b>${esc(s.name)}</b><span>${esc(s.description||'（无描述）')}</span></div>`).join('') || '<div class="empty">（skills/ 目录为空）</div>';
    main.innerHTML = `<div class="card"><h2>Skill <span class="count">${esc(d.total||0)} 个</span></h2>
      <div class="grid3">${cards}</div></div>`;
  } else if(tab==='tools'){
    const d = await api('/api/system/tools');
    const rows = (d.tools||[]).map(t=>`<tr><td>${esc(t.name)}</td><td>${esc(t.tool)}</td>
      <td>${t.ready ? '<span class="pill ok">就绪</span>' : '<span class="pill bad">缺失</span>'}</td>
      <td style="font-size:11px">${esc(t.path||'—')}</td><td style="font-size:11.5px" class="muted">${esc(t.description||'')}</td></tr>`).join('');
    main.innerHTML = `<div class="card"><h2>工具 <span class="count">${esc(d.ready||0)}/${esc(d.total||0)} 就绪</span></h2>
      <table><tr><th>适配器</th><th>工具</th><th>状态</th><th>路径</th><th>说明</th></tr>
      ${rows}</table></div>`;
  } else if(tab==='notify'){
    const d = await api('/api/system/notify');
    const rows = (d.engagements||[]).flatMap(e=>(e.channels||[]).map(c=>`<tr><td>${esc(e.name)}</td><td>${esc(c.type)}</td><td style="font-size:11px">${esc(c.url)}</td><td>${esc(c.min_severity)}</td></tr>`)).join('');
    main.innerHTML = `<div class="card"><h2>通知推送 <span class="count">${esc((d.engagements||[]).length)} 个交战配置了渠道</span></h2>
      <table><tr><th>交战</th><th>渠道</th><th>URL</th><th>最低级别</th></tr>
      ${rows || '<tr><td colspan="4">（无通知配置）</td></tr>'}</table></div>`;
  } else if(tab==='rules'){
    if(!eng) return;
    const d = await api(engURL('/rules'));
    const ruleRows = (d.rules||[]).map(r=>`<tr><td>${esc(r.id)}</td><td>${esc(r.description)}</td><td style="font-size:11px">${esc((r.applies||[]).join(', '))}</td><td><code>${esc(r.pattern||'')}</code></td></tr>`).join('');
    const preRows = (d.preauth||[]).map(r=>`<tr><td>${esc(r.adapter)}</td><td><code>${esc(r.pattern||'')}</code></td><td>${esc(r.note||'')}</td><td>${esc(r.created_ts||'')}</td></tr>`).join('');
    main.innerHTML = `<div class="card"><h2>拦截规则 <span class="count">${esc((d.rules||[]).length)} 条内置/扩展</span></h2>
      <table><tr><th>ID</th><th>说明</th><th>适用适配器</th><th>匹配模式</th></tr>
      ${ruleRows}</table></div>
    <div class="card"><h2>预授权 <span class="count">${esc((d.preauth||[]).length)} 条</span></h2>
      <div class="inline-form">
        <input id="preAdapter" placeholder="adapter（如 browser-action）">
        <input id="prePattern" placeholder="参数正则（默认 .*）">
        <input id="preNote" placeholder="备注（可选）">
        <button class="primary" id="preAdd">添加放行</button>
        <button class="ghost" id="preClear">清空</button>
      </div>
      <table><tr><th>适配器</th><th>模式</th><th>备注</th><th>时间</th></tr>
      ${preRows || '<tr><td colspan="4">（暂无预授权）</td></tr>'}</table></div>`;
    document.getElementById('preAdd').onclick = async () => {
      const adapter = (document.getElementById('preAdapter').value||'').trim(); if (!adapter) return;
      const pattern = (document.getElementById('prePattern').value||'').trim() || '.*';
      const note = (document.getElementById('preNote').value||'').trim();
      await api(engURL('/preauth'), {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({adapter, pattern, note})});
      toast('已添加预授权: ' + adapter);
      render();
    };
    document.getElementById('preClear').onclick = async () => {
      await api(engURL('/preauth'), {method:'DELETE'});
      toast('已清空预授权');
      render();
    };
  } else if(tab==='approvals'){
    if(!eng) return;
    const d = await api(engURL('/rules'));
    const rows = (d.blocked||[]).map(b=>`<tr><td>${esc(b.ts)}</td><td>${esc(b.adapter)}</td><td>${esc(b.note)}</td></tr>`).join('');
    main.innerHTML = `<div class="card"><h2>审批记录 <span class="count">${esc((d.blocked||[]).length)} 条拦截/拒绝</span></h2>
      <table><tr><th>时间</th><th>适配器</th><th>说明</th></tr>
      ${rows || '<tr><td colspan="3">（暂无拦截记录）</td></tr>'}</table></div>`;
  } else if(tab==='logs'){
    if(!eng) return;
    const d = await api(engURL('/audit?tail=200'));
    const rows = (d.entries||[]).slice().reverse().map(e=>`<tr><td>${esc(e.ts||'')}</td><td>${esc(e.adapter||'')}</td>
      <td>${e.ok ? '<span class="pill ok">ok</span>' : '<span class="pill bad">fail</span>'}</td>
      <td style="font-size:11.5px">${esc(e.note||'')}</td><td><code>${esc((e.hash||'').slice(0,12))}</code></td></tr>`).join('');
    main.innerHTML = `<div class="card"><h2>审计日志 <span class="count">最近 ${esc((d.entries||[]).length)} 条</span></h2>
      <table><tr><th>时间</th><th>适配器</th><th>状态</th><th>说明</th><th>hash</th></tr>
      ${rows || '<tr><td colspan="5">（暂无日志）</td></tr>'}</table></div>`;
  } else if(tab==='config'){
    const d = await api('/api/system/config');
    main.innerHTML = `<div class="card"><h2>系统配置</h2>
      <dl class="kv">
        <dt>版本</dt><dd>${esc(d.version)}</dd>
        <dt>工作目录</dt><dd>${esc(d.cwd)}</dd>
        <dt>Vault 路径</dt><dd>${esc(d.vault)}</dd>
        <dt>面板 token 来源</dt><dd>${esc(d.panel_token_source)}</dd>
        <dt>面板默认端口</dt><dd>${esc(d.panel_port_default)}</dd>
        <dt>交战目录</dt><dd>${esc(d.engagements_dir)}</dd>
      </dl></div>`;
  }
  subscribeEvents(tab);
}
function subscribeEvents(tab){
  if (evtSource){ evtSource.close(); evtSource = null; }
  if (tab!=='dash' || !eng) return;
  const token = sessionStorage.getItem('camty_token') || '';
  const url = engURL('/events') + (token ? '?token=' + encodeURIComponent(token) : '');
  evtSource = new EventSource(url);
  evtSource.onmessage = ev => {
    const data = JSON.parse(ev.data);
    if (data.state) setEnginePill(data.state.engine||'idle');
    const box = document.getElementById('live-activity');
    if (box && (data.activity||[]).length){
      box.innerHTML = (data.activity||[]).slice(-8).map(a =>
        `<div class="live-item">[${esc(a.ts)}] ${esc(a.node_id||'')} ${esc(a.tool)}: ${esc((a.result_digest||'').slice(0,90))}</div>`
      ).join('') + box.innerHTML.split('</div>').slice(0, 24).join('</div>');
    }
  };
}
$('#steerInput') && ($('#steerInput').onkeydown = async (ev) => {
  if (ev.key !== 'Enter' || !eng) return;
  const msg = ev.target.value.trim(); if (!msg) return;
  await api(engURL('/steer'), {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({message: msg})});
  ev.target.value = '';
  const box = $('#toast'); box.textContent = '已注入转向: ' + msg.slice(0,40); box.style.display='block';
  setTimeout(()=>box.style.display='none', 2500);
});
$('#engineBtn').onclick = async () => {
  if(!eng) return;
  const r = await api(engURL('/engine'), {method:'POST', headers:{'Content-Type':'application/json'}, body:'{}'});
  $('#toast').textContent = '引擎: ' + r.status; $('#toast').style.display='block';
  setTimeout(()=>$('#toast').style.display='none', 3000);
  render();
};
let fdgTimer = null;
function renderFDG(tree){
  if (fdgTimer) cancelAnimationFrame(fdgTimer);
  const nodes = [], links = [];
  const walk = (n, parent) => { const i = nodes.length; nodes.push({...n, idx: i, x: 360+Math.random()*120-60, y: 240+Math.random()*120-60, vx:0, vy:0});
    (n.children||[]).forEach(c => { walk(c, n); links.push([nodes.filter(x=>x.dedup_key===n.dedup_key)[0].idx, nodes.filter(x=>x.dedup_key===c.dedup_key)[0].idx]); }); };
  (tree||[]).forEach(t => walk(t, null));
  const colors = {root_domain:'#c0392b', subdomain:'#e67e22', host:'#f39c12', service:'#27ae60', endpoint:'#2980b9'};
  const canvas = document.getElementById('fdg'); if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const step = () => {
    for (let i=0;i<nodes.length;i++){ const a=nodes[i];
      for (let j=i+1;j<nodes.length;j++){ const b=nodes[j];
        let dx=a.x-b.x, dy=a.y-b.y, d2=dx*dx+dy*dy+40, d=Math.sqrt(d2);
        const f=1800/d2; dx/=d; dy/=d; a.vx+=dx*f; a.vy+=dy*f; b.vx-=dx*f; b.vy-=dy*f; }
      a.vx += (360-a.x)*0.003; a.vy += (240-a.y)*0.003; }
    links.forEach(([s,t2])=>{ const a=nodes[s], b=nodes[t2];
      const dx=b.x-a.x, dy=b.y-a.y, d=Math.sqrt(dx*dx+dy*dy)||1;
      const f=(d-60)*0.02; a.vx+=dx/d*f; a.vy+=dy/d*f; b.vx-=dx/d*f; b.vy-=dy/d*f; });
    ctx.clearRect(0,0,720,480);
    links.forEach(([s,t2])=>{ ctx.strokeStyle='#2a3347'; ctx.beginPath();
      ctx.moveTo(nodes[s].x,nodes[s].y); ctx.lineTo(nodes[t2].x,nodes[t2].y); ctx.stroke(); });
    nodes.forEach(n=>{ n.x+=n.vx*0.85; n.y+=n.vy*0.85; n.vx*=0.85; n.vy*=0.85;
      ctx.beginPath(); ctx.arc(n.x,n.y, n.kind==='endpoint'?3:6, 0, 7);
      ctx.fillStyle = Object.hasOwn(colors, n.kind) ? colors[n.kind] : '#7f8c8d'; ctx.fill();
      if (n.tested){ ctx.strokeStyle='#2ecc71'; ctx.lineWidth=2; ctx.stroke(); ctx.lineWidth=1; } });
    fdgTimer = requestAnimationFrame(step);
  };
  step();
  canvas.onclick = (ev) => {
    const rect = canvas.getBoundingClientRect();
    const mx = (ev.clientX-rect.left)*(720/rect.width), my = ev.clientY-rect.top;
    const hit = nodes.find(n => (n.x-mx)**2+(n.y-my)**2 < 144);
    if (!hit){ document.getElementById('fdg-detail').innerHTML = ''; return; }
    const src = hit.source ? '· 来源 ' + hit.source : '';
    document.getElementById('fdg-detail').innerHTML =
      `<b style="color:${esc(Object.hasOwn(colors, hit.kind) ? colors[hit.kind] : '#fff')}">${esc(hit.kind)}</b> ${esc(hit.value)} ${esc(hit.tested?'✓ 已测':'○ 未测')} ${esc(src)}`;
  };
}
if (!sessionStorage.getItem('camty_token')) {
  location.replace('/login');
} else {
  loadEngs().then(render);
  setInterval(()=>{ if(eng && activeTab()==='dash') render(); }, 8000);
}
</script></body></html>"""


_LOGIN_PAGE = """<!doctype html><html lang="zh"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="object-src 'none'; base-uri 'none'; frame-ancestors 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Camty · 登录</title>
<style>
:root{--bg:#0a0c11;--panel:#131722;--border:#232a3b;--text:#e7eaf1;--muted:#8a93a8;--dim:#5f677b;--accent:#e5484d;--accent-2:#ff6369}
*{box-sizing:border-box}
html,body{height:100%}
body{margin:0;font-family:'Inter','Segoe UI',system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--text);-webkit-font-smoothing:antialiased}
.login-shell{display:flex;min-height:100vh}
.login-brand{position:relative;flex:0 0 42%;max-width:640px;display:flex;flex-direction:column;justify-content:center;align-items:center;gap:20px;padding:48px;overflow:hidden;background:radial-gradient(120% 120% at 20% 10%,#1a1f2e 0%,#0d1017 55%,#080a0e 100%);border-right:1px solid var(--border)}
.login-brand::before{content:"";position:absolute;width:520px;height:520px;border-radius:50%;border:1px solid rgba(229,72,77,.10)}
.login-brand::after{content:"";position:absolute;width:380px;height:380px;border-radius:50%;border:1px solid rgba(229,72,77,.16)}
.brand-ring{position:absolute;width:240px;height:240px;border-radius:50%;border:1px solid rgba(229,72,77,.24)}
.brand-logo{position:relative;margin:0;font-family:'Cascadia Code',Consolas,monospace;font-size:11px;line-height:1.08;color:var(--accent);white-space:pre;text-shadow:0 0 26px rgba(229,72,77,.35)}
.login-brand h1{position:relative;margin:4px 0 0;font-size:22px;font-weight:650;letter-spacing:.1em}
.login-brand p{position:relative;margin:0;color:var(--muted);font-size:13px}
.brand-tags{position:relative;display:flex;gap:8px;flex-wrap:wrap;justify-content:center;margin-top:4px}
.brand-tags span{font-size:11.5px;color:#b9c0d0;border:1px solid var(--border);background:rgba(19,23,34,.6);padding:4px 10px;border-radius:999px}
.login-main{flex:1;display:flex;align-items:center;justify-content:center;padding:40px 24px;background:var(--bg)}
.login-card{width:100%;max-width:380px;animation:rise .35s ease both}
@keyframes rise{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
.login-card h2{margin:0 0 6px;font-size:22px;font-weight:650}
.login-card .lead{margin:0 0 26px;color:var(--muted);font-size:13.5px;line-height:1.6}
.field label{display:block;font-size:12px;color:var(--muted);margin-bottom:7px}
.field input{width:100%;background:var(--panel);border:1px solid var(--border);color:var(--text);border-radius:10px;padding:12px 13px;font-size:14px;outline:none;transition:.15s;font-family:inherit}
.field input:focus{border-color:rgba(229,72,77,.7);box-shadow:0 0 0 3px rgba(229,72,77,.15)}
.login-error{min-height:18px;font-size:12.5px;color:#ff8b8f;margin:10px 0 4px}
.login-btn{width:100%;margin-top:6px;background:var(--accent);border:0;color:#fff;font-size:14px;font-weight:600;padding:12px;border-radius:10px;cursor:pointer;transition:.15s;font-family:inherit}
.login-btn:hover{background:var(--accent-2)}
.login-btn:disabled{opacity:.55;cursor:not-allowed}
.login-hint{margin-top:22px;font-size:12px;color:var(--dim);line-height:1.7;border-top:1px solid var(--border);padding-top:16px}
.login-hint code{background:var(--panel);border:1px solid var(--border);border-radius:5px;padding:1px 5px;font-size:11.5px;color:#c8cfdd}
body.leaving .login-shell{opacity:0;transform:scale(.995);transition:opacity .18s ease,transform .18s ease}
@media (max-width:860px){.login-brand{display:none}}
</style></head><body>
<div class="login-shell">
  <aside class="login-brand">
    <div class="brand-ring"></div>
    <pre class="brand-logo">▄▄▀▀▀▀▀▀▄▄  ▄▄▀▀▀▀▀▀▄▄  ██▄▄  ▄▄██  ▀▀▀▀██▀▀▀▀  ██      ██
██          ██▄▄▄▄▄▄██  ██  ██  ██      ██        ▀▀▄▄▀▀
██      ▄▄  ██      ██  ██      ██      ██          ██
  ▀▀▀▀▀▀    ▀▀      ▀▀  ▀▀      ▀▀      ▀▀          ▀▀</pre>
    <h1>CAMTY</h1>
    <p>红队交战工作台</p>
    <div class="brand-tags"><span>证据优先</span><span>断点续跑</span><span>全程留痕</span></div>
  </aside>
  <main class="login-main">
    <div class="login-card">
      <h2>登录</h2>
      <p class="lead">请输入面板访问令牌，进入交战控制台。</p>
      <form id="loginForm" autocomplete="off">
        <div class="field">
          <label for="token">访问令牌</label>
          <input id="token" type="password" placeholder="粘贴面板 token" autocomplete="current-password" autofocus>
        </div>
        <div class="login-error" id="loginError"></div>
        <button class="login-btn" id="loginBtn" type="submit">进入控制台</button>
      </form>
      <p class="login-hint">令牌在启动 <code>camty panel</code> 时打印在终端；也可通过环境变量 <code>CAMTY_PANEL_TOKEN</code> 指定。会话仅保存在当前标签页。</p>
    </div>
  </main>
</div>
<script>
(function(){
  if (sessionStorage.getItem('camty_token')) { location.replace('/'); return; }
  var form = document.getElementById('loginForm');
  var input = document.getElementById('token');
  var err = document.getElementById('loginError');
  var btn = document.getElementById('loginBtn');
  form.addEventListener('submit', function(ev){
    ev.preventDefault();
    var t = input.value.trim();
    if (!t) { err.textContent = '请输入访问令牌'; return; }
    btn.disabled = true; btn.textContent = '验证中…'; err.textContent = '';
    fetch('/api/login', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({token: t})})
      .then(function(r){
        if (r.ok) {
          sessionStorage.setItem('camty_token', t);
          document.body.classList.add('leaving');
          setTimeout(function(){ location.replace('/'); }, 180);
          return;
        }
        err.textContent = '令牌不正确，请检查后重试';
        btn.disabled = false; btn.textContent = '进入控制台';
      })
      .catch(function(){
        err.textContent = '无法连接面板服务，请确认 camty panel 正在运行';
        btn.disabled = false; btn.textContent = '进入控制台';
      });
  });
})();
</script></body></html>
"""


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
