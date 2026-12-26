"""平台级持久化（SQLite）：Agent / MCP / 通知 / 任务分类模板归档 / 对话 / 触发器 / 设置。

与交战目录内的 state.db 分离：这里存跨交战的全局平台数据，默认落在
~/.camty/platform.db（CAMTY_STATE_DIR / CAMTY_PLATFORM_DB 可覆盖）。
引擎/测试在未显式使用平台数据时不创建此文件（read-only 辅助函数先检查存在性）。
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS agents (
    key TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    builtin INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    description TEXT NOT NULL DEFAULT '',
    prompt TEXT,
    wrapup TEXT,
    config TEXT NOT NULL DEFAULT '{}',
    created_ts TEXT NOT NULL,
    updated_ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS agent_prompts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_key TEXT NOT NULL,
    version INTEGER NOT NULL,
    prompt TEXT NOT NULL,
    created_ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS agent_triggers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_key TEXT NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL DEFAULT 'chat',
    engagement TEXT NOT NULL DEFAULT '',
    prompt TEXT NOT NULL DEFAULT '',
    interval_seconds INTEGER NOT NULL DEFAULT 0,
    daily_time TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    last_run_ts TEXT NOT NULL DEFAULT '',
    created_ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS mcp_servers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    transport TEXT NOT NULL DEFAULT 'http',
    url TEXT NOT NULL DEFAULT '',
    token TEXT NOT NULL DEFAULT '',
    command TEXT NOT NULL DEFAULT '',
    args TEXT NOT NULL DEFAULT '',
    env TEXT NOT NULL DEFAULT '{}',
    enabled INTEGER NOT NULL DEFAULT 1,
    tools TEXT NOT NULL DEFAULT '[]',
    created_ts TEXT NOT NULL,
    updated_ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS resource_visibility (
    kind TEXT NOT NULL,
    ref TEXT NOT NULL,
    agent_key TEXT NOT NULL,
    visible INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (kind, ref, agent_key)
);
CREATE TABLE IF NOT EXISTS notification_channels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    type TEXT NOT NULL DEFAULT 'webhook',
    url TEXT NOT NULL DEFAULT '',
    chat_id TEXT NOT NULL DEFAULT '',
    min_severity TEXT NOT NULL DEFAULT 'high',
    events TEXT NOT NULL DEFAULT '["finding"]',
    engagement TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_ts TEXT NOT NULL,
    updated_ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notification_deliveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    channel_id INTEGER,
    channel_name TEXT NOT NULL DEFAULT '',
    type TEXT NOT NULL DEFAULT '',
    ts TEXT NOT NULL,
    ok INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '',
    payload TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS task_categories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    created_ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS task_templates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    goal TEXT NOT NULL DEFAULT '',
    pack TEXT NOT NULL DEFAULT 'ext-web',
    scope TEXT NOT NULL DEFAULT '{}',
    constraints TEXT NOT NULL DEFAULT '[]',
    category_id INTEGER,
    created_ts TEXT NOT NULL,
    updated_ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS task_meta (
    engagement TEXT PRIMARY KEY,
    category_id INTEGER,
    pinned INTEGER NOT NULL DEFAULT 0,
    updated_ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS task_archives (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    archive_path TEXT NOT NULL,
    archived_ts TEXT NOT NULL,
    meta TEXT NOT NULL DEFAULT '{}',
    state TEXT NOT NULL DEFAULT 'archived'
);
CREATE TABLE IF NOT EXISTS conversations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL DEFAULT '',
    engagement TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL DEFAULT '',
    created_ts TEXT NOT NULL,
    updated_ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS conversation_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    conversation_id INTEGER NOT NULL,
    role TEXT NOT NULL,
    content TEXT NOT NULL DEFAULT '',
    ts TEXT NOT NULL,
    meta TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS llm_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    engagement TEXT NOT NULL DEFAULT '',
    latency_ms INTEGER NOT NULL DEFAULT 0,
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    ok INTEGER NOT NULL DEFAULT 1,
    error TEXT NOT NULL DEFAULT '',
    request TEXT NOT NULL DEFAULT '',
    response TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_llm_records_ts ON llm_records(ts);
CREATE TABLE IF NOT EXISTS asset_intercept_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL DEFAULT 'fuzzy_domain',
    pattern TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_ts TEXT NOT NULL,
    updated_ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS task_intercept_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'fuzzy_domain',
    pattern TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL DEFAULT 'block',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_ts TEXT NOT NULL,
    updated_ts TEXT NOT NULL
);
"""


def state_dir() -> Path:
    raw = os.environ.get("CAMTY_STATE_DIR", "").strip()
    return Path(raw).expanduser() if raw else Path.home() / ".camty"


def platform_db_path() -> Path:
    raw = os.environ.get("CAMTY_PLATFORM_DB", "").strip()
    return Path(raw).expanduser() if raw else state_dir() / "platform.db"


def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _json_load(raw, default):
    if raw is None or raw == "":
        return default
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return default


class PlatformStore:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else platform_db_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self.conn.executescript(_SCHEMA)
        self.conn.commit()

    def close(self) -> None:
        with self._lock:
            self.conn.close()

    # ---- 通用设置 ----

    def get_setting(self, key: str, default=None):
        with self._lock:
            row = self.conn.execute(
                "SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return _json_load(row[0], default) if row else default

    def set_setting(self, key: str, value) -> None:
        with self._lock:
            self.conn.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, json.dumps(value, ensure_ascii=False)))
            self.conn.commit()

    def all_settings(self) -> dict:
        with self._lock:
            rows = self.conn.execute("SELECT key, value FROM settings").fetchall()
        return {k: _json_load(v, None) for k, v in rows}

    # ---- Agent 覆盖 ----

    def agent_overrides(self) -> dict[str, dict]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT key, name, enabled, description, prompt, wrapup, config, updated_ts "
                "FROM agents").fetchall()
        return {
            r[0]: {
                "key": r[0], "name": r[1], "enabled": bool(r[2]), "description": r[3],
                "prompt": r[4], "wrapup": r[5],
                "config": _json_load(r[6], {}), "updated_ts": r[7],
            }
            for r in rows
        }

    def save_agent(self, key: str, *, name: str, description: str, enabled: bool,
                   prompt: str | None, wrapup: str | None, config: dict) -> None:
        ts = _now()
        with self._lock:
            existing = self.conn.execute(
                "SELECT key FROM agents WHERE key = ?", (key,)).fetchone()
            if existing:
                self.conn.execute(
                    "UPDATE agents SET name = ?, description = ?, enabled = ?, prompt = ?, "
                    "wrapup = ?, config = ?, updated_ts = ? WHERE key = ?",
                    (name, description, 1 if enabled else 0, prompt, wrapup,
                     json.dumps(config or {}, ensure_ascii=False), ts, key))
            else:
                self.conn.execute(
                    "INSERT INTO agents (key, name, builtin, enabled, description, prompt, "
                    "wrapup, config, created_ts, updated_ts) VALUES (?, ?, 0, ?, ?, ?, ?, ?, ?, ?)",
                    (key, name, 1 if enabled else 0, description, prompt, wrapup,
                     json.dumps(config or {}, ensure_ascii=False), ts, ts))
            self.conn.commit()

    def add_agent_version(self, key: str, prompt: str) -> int:
        with self._lock:
            row = self.conn.execute(
                "SELECT COALESCE(MAX(version), 0) FROM agent_prompts WHERE agent_key = ?",
                (key,)).fetchone()
            version = int(row[0] or 0) + 1
            self.conn.execute(
                "INSERT INTO agent_prompts (agent_key, version, prompt, created_ts) "
                "VALUES (?, ?, ?, ?)", (key, version, prompt, _now()))
            self.conn.commit()
            return version

    def agent_versions(self, key: str) -> list[dict]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT version, prompt, created_ts FROM agent_prompts "
                "WHERE agent_key = ? ORDER BY version DESC", (key,)).fetchall()
        return [{"version": r[0], "prompt": r[1], "created_ts": r[2]} for r in rows]

    # ---- 触发器 ----

    def triggers(self, agent_key: str | None = None) -> list[dict]:
        with self._lock:
            if agent_key:
                rows = self.conn.execute(
                    "SELECT id, agent_key, name, action, engagement, prompt, interval_seconds, "
                    "daily_time, enabled, last_run_ts, created_ts FROM agent_triggers "
                    "WHERE agent_key = ? ORDER BY id", (agent_key,)).fetchall()
            else:
                rows = self.conn.execute(
                    "SELECT id, agent_key, name, action, engagement, prompt, interval_seconds, "
                    "daily_time, enabled, last_run_ts, created_ts FROM agent_triggers ORDER BY id"
                ).fetchall()
        return [
            {"id": r[0], "agent_key": r[1], "name": r[2], "action": r[3],
             "engagement": r[4], "prompt": r[5], "interval_seconds": r[6],
             "daily_time": r[7], "enabled": bool(r[8]), "last_run_ts": r[9],
             "created_ts": r[10]}
            for r in rows
        ]

    def add_trigger(self, data: dict) -> dict:
        with self._lock:
            cur = self.conn.execute(
                "INSERT INTO agent_triggers (agent_key, name, action, engagement, prompt, "
                "interval_seconds, daily_time, enabled, created_ts) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (data["agent_key"], data.get("name", ""), data.get("action", "chat"),
                 data.get("engagement", ""), data.get("prompt", ""),
                 int(data.get("interval_seconds") or 0), data.get("daily_time", ""),
                 1 if data.get("enabled", True) else 0, _now()))
            self.conn.commit()
            tid = cur.lastrowid
        return next(t for t in self.triggers() if t["id"] == tid)

    def update_trigger(self, tid: int, patch: dict) -> dict | None:
        current = next((t for t in self.triggers() if t["id"] == tid), None)
        if not current:
            return None
        merged = {**current, **{k: v for k, v in patch.items() if v is not None}}
        with self._lock:
            self.conn.execute(
                "UPDATE agent_triggers SET name = ?, action = ?, engagement = ?, prompt = ?, "
                "interval_seconds = ?, daily_time = ?, enabled = ?, last_run_ts = ? WHERE id = ?",
                (merged["name"], merged["action"], merged["engagement"], merged["prompt"],
                 int(merged["interval_seconds"] or 0), merged["daily_time"],
                 1 if merged["enabled"] else 0, merged["last_run_ts"], tid))
            self.conn.commit()
        return next(t for t in self.triggers() if t["id"] == tid)

    def delete_trigger(self, tid: int) -> bool:
        with self._lock:
            cur = self.conn.execute("DELETE FROM agent_triggers WHERE id = ?", (tid,))
            self.conn.commit()
            return cur.rowcount > 0

    # ---- MCP 服务器 ----

    def _mcp_row(self, r) -> dict:
        return {
            "id": r[0], "name": r[1], "transport": r[2], "url": r[3],
            "token": r[4], "command": r[5], "args": r[6],
            "env": _json_load(r[7], {}), "enabled": bool(r[8]),
            "tools": _json_load(r[9], []), "created_ts": r[10], "updated_ts": r[11],
        }

    def mcp_servers(self) -> list[dict]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT id, name, transport, url, token, command, args, env, enabled, tools, "
                "created_ts, updated_ts FROM mcp_servers ORDER BY id").fetchall()
        return [self._mcp_row(r) for r in rows]

    def get_mcp(self, sid: int) -> dict | None:
        return next((s for s in self.mcp_servers() if s["id"] == sid), None)

    def save_mcp(self, data: dict, sid: int | None = None) -> dict:
        ts = _now()
        args = data.get("args") or ""
        if isinstance(args, list):
            args = " ".join(str(a) for a in args)
        env = data.get("env") or {}
        env_text = env if isinstance(env, str) else json.dumps(env, ensure_ascii=False)
        with self._lock:
            if sid:
                self.conn.execute(
                    "UPDATE mcp_servers SET name = ?, transport = ?, url = ?, token = ?, "
                    "command = ?, args = ?, env = ?, enabled = ?, updated_ts = ? WHERE id = ?",
                    (data["name"], data.get("transport", "http"), data.get("url", ""),
                     data.get("token", ""), data.get("command", ""), args, env_text,
                     1 if data.get("enabled", True) else 0, ts, sid))
                self.conn.commit()
                target = sid
            else:
                cur = self.conn.execute(
                    "INSERT INTO mcp_servers (name, transport, url, token, command, args, env, "
                    "enabled, created_ts, updated_ts) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (data["name"], data.get("transport", "http"), data.get("url", ""),
                     data.get("token", ""), data.get("command", ""), args, env_text,
                     1 if data.get("enabled", True) else 0, ts, ts))
                self.conn.commit()
                target = cur.lastrowid
        return self.get_mcp(target)  # type: ignore[return-value]

    def delete_mcp(self, sid: int) -> bool:
        with self._lock:
            cur = self.conn.execute("DELETE FROM mcp_servers WHERE id = ?", (sid,))
            self.conn.execute(
                "DELETE FROM resource_visibility WHERE kind = 'mcp' AND ref = ?", (str(sid),))
            self.conn.commit()
            return cur.rowcount > 0

    def set_mcp_tools(self, sid: int, tools: list) -> None:
        with self._lock:
            self.conn.execute(
                "UPDATE mcp_servers SET tools = ?, updated_ts = ? WHERE id = ?",
                (json.dumps(tools, ensure_ascii=False), _now(), sid))
            self.conn.commit()

    # ---- 可见性 ----

    def visibility(self, kind: str, ref: str) -> dict[str, bool]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT agent_key, visible FROM resource_visibility WHERE kind = ? AND ref = ?",
                (kind, ref)).fetchall()
        return {r[0]: bool(r[1]) for r in rows}

    def set_visibility(self, kind: str, ref: str, agent_key: str, visible: bool) -> None:
        with self._lock:
            self.conn.execute(
                "INSERT INTO resource_visibility (kind, ref, agent_key, visible) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(kind, ref, agent_key) DO UPDATE SET visible = excluded.visible",
                (kind, ref, agent_key, 1 if visible else 0))
            self.conn.commit()

    def is_visible(self, kind: str, ref: str, agent_key: str) -> bool:
        with self._lock:
            row = self.conn.execute(
                "SELECT visible FROM resource_visibility WHERE kind = ? AND ref = ? AND agent_key = ?",
                (kind, ref, agent_key)).fetchone()
        return True if row is None else bool(row[0])

    # ---- 通知渠道 ----

    def _notify_row(self, r) -> dict:
        return {
            "id": r[0], "name": r[1], "type": r[2], "url": r[3], "chat_id": r[4],
            "min_severity": r[5], "events": _json_load(r[6], ["finding"]),
            "engagement": r[7], "enabled": bool(r[8]),
            "created_ts": r[9], "updated_ts": r[10],
        }

    def notify_channels(self) -> list[dict]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT id, name, type, url, chat_id, min_severity, events, engagement, enabled, "
                "created_ts, updated_ts FROM notification_channels ORDER BY id").fetchall()
        return [self._notify_row(r) for r in rows]

    def get_channel(self, cid: int) -> dict | None:
        return next((c for c in self.notify_channels() if c["id"] == cid), None)

    def save_channel(self, data: dict, cid: int | None = None) -> dict:
        ts = _now()
        events = data.get("events") or ["finding"]
        if isinstance(events, list):
            events = json.dumps(events, ensure_ascii=False)
        with self._lock:
            if cid:
                self.conn.execute(
                    "UPDATE notification_channels SET name = ?, type = ?, url = ?, chat_id = ?, "
                    "min_severity = ?, events = ?, engagement = ?, enabled = ?, updated_ts = ? "
                    "WHERE id = ?",
                    (data.get("name", ""), data.get("type", "webhook"), data.get("url", ""),
                     data.get("chat_id", ""), data.get("min_severity", "high"), events,
                     data.get("engagement", ""), 1 if data.get("enabled", True) else 0, ts, cid))
                self.conn.commit()
                target = cid
            else:
                cur = self.conn.execute(
                    "INSERT INTO notification_channels (name, type, url, chat_id, min_severity, "
                    "events, engagement, enabled, created_ts, updated_ts) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (data.get("name", ""), data.get("type", "webhook"), data.get("url", ""),
                     data.get("chat_id", ""), data.get("min_severity", "high"), events,
                     data.get("engagement", ""), 1 if data.get("enabled", True) else 0, ts, ts))
                self.conn.commit()
                target = cur.lastrowid
        return self.get_channel(target)  # type: ignore[return-value]

    def delete_channel(self, cid: int) -> bool:
        with self._lock:
            cur = self.conn.execute("DELETE FROM notification_channels WHERE id = ?", (cid,))
            self.conn.commit()
            return cur.rowcount > 0

    def add_delivery(self, channel_id: int | None, channel_name: str, ctype: str,
                     ok: bool, status: str, error: str = "", payload: str = "") -> int:
        with self._lock:
            cur = self.conn.execute(
                "INSERT INTO notification_deliveries (channel_id, channel_name, type, ts, ok, "
                "status, error, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (channel_id, channel_name, ctype, _now(), 1 if ok else 0, status,
                 error[:300], payload[:2000]))
            self.conn.commit()
            return cur.lastrowid

    def deliveries(self, limit: int = 100) -> list[dict]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT id, channel_id, channel_name, type, ts, ok, status, error, payload "
                "FROM notification_deliveries ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [
            {"id": r[0], "channel_id": r[1], "channel_name": r[2], "type": r[3],
             "ts": r[4], "ok": bool(r[5]), "status": r[6], "error": r[7], "payload": r[8]}
            for r in rows
        ]

    def get_delivery(self, did: int) -> dict | None:
        with self._lock:
            row = self.conn.execute(
                "SELECT id, channel_id, channel_name, type, ts, ok, status, error, payload "
                "FROM notification_deliveries WHERE id = ?", (did,)).fetchone()
        if not row:
            return None
        return {"id": row[0], "channel_id": row[1], "channel_name": row[2], "type": row[3],
                "ts": row[4], "ok": bool(row[5]), "status": row[6], "error": row[7],
                "payload": row[8]}

    # ---- 任务分类 / 模板 / 元数据 / 归档 ----

    def categories(self) -> list[dict]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT id, name, created_ts FROM task_categories ORDER BY id").fetchall()
        return [{"id": r[0], "name": r[1], "created_ts": r[2]} for r in rows]

    def create_category(self, name: str) -> dict:
        with self._lock:
            cur = self.conn.execute(
                "INSERT INTO task_categories (name, created_ts) VALUES (?, ?)", (name, _now()))
            self.conn.commit()
            cid = cur.lastrowid
        return {"id": cid, "name": name}

    def rename_category(self, cid: int, name: str) -> bool:
        with self._lock:
            cur = self.conn.execute(
                "UPDATE task_categories SET name = ? WHERE id = ?", (name, cid))
            self.conn.commit()
            return cur.rowcount > 0

    def delete_category(self, cid: int) -> bool:
        with self._lock:
            cur = self.conn.execute("DELETE FROM task_categories WHERE id = ?", (cid,))
            self.conn.execute(
                "UPDATE task_meta SET category_id = NULL WHERE category_id = ?", (cid,))
            self.conn.execute(
                "UPDATE task_templates SET category_id = NULL WHERE category_id = ?", (cid,))
            self.conn.commit()
            return cur.rowcount > 0

    def task_meta(self) -> dict[str, dict]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT engagement, category_id, pinned FROM task_meta").fetchall()
        return {r[0]: {"category_id": r[1], "pinned": bool(r[2])} for r in rows}

    def set_task_meta(self, engagement: str, category_id=None, pinned: bool | None = None) -> None:
        current = self.task_meta().get(engagement, {"category_id": None, "pinned": False})
        if category_id is not None:
            current["category_id"] = category_id or None
        if pinned is not None:
            current["pinned"] = bool(pinned)
        with self._lock:
            self.conn.execute(
                "INSERT INTO task_meta (engagement, category_id, pinned, updated_ts) "
                "VALUES (?, ?, ?, ?) ON CONFLICT(engagement) DO UPDATE SET "
                "category_id = excluded.category_id, pinned = excluded.pinned, "
                "updated_ts = excluded.updated_ts",
                (engagement, current["category_id"], 1 if current["pinned"] else 0, _now()))
            self.conn.commit()

    def _template_row(self, r) -> dict:
        return {"id": r[0], "name": r[1], "description": r[2], "goal": r[3],
                "pack": r[4], "scope": _json_load(r[5], {}),
                "constraints": _json_load(r[6], []), "category_id": r[7],
                "created_ts": r[8], "updated_ts": r[9]}

    def templates(self) -> list[dict]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT id, name, description, goal, pack, scope, constraints, category_id, "
                "created_ts, updated_ts FROM task_templates ORDER BY id").fetchall()
        return [self._template_row(r) for r in rows]

    def get_template(self, tid: int) -> dict | None:
        return next((t for t in self.templates() if t["id"] == tid), None)

    def save_template(self, data: dict, tid: int | None = None) -> dict:
        ts = _now()
        scope = data.get("scope") or {}
        constraints = data.get("constraints") or []
        scope_text = scope if isinstance(scope, str) else json.dumps(scope, ensure_ascii=False)
        cons_text = (constraints if isinstance(constraints, str)
                     else json.dumps(constraints, ensure_ascii=False))
        with self._lock:
            if tid:
                self.conn.execute(
                    "UPDATE task_templates SET name = ?, description = ?, goal = ?, pack = ?, "
                    "scope = ?, constraints = ?, category_id = ?, updated_ts = ? WHERE id = ?",
                    (data.get("name", ""), data.get("description", ""), data.get("goal", ""),
                     data.get("pack", "ext-web"), scope_text, cons_text,
                     data.get("category_id"), ts, tid))
                self.conn.commit()
                target = tid
            else:
                cur = self.conn.execute(
                    "INSERT INTO task_templates (name, description, goal, pack, scope, constraints, "
                    "category_id, created_ts, updated_ts) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (data.get("name", ""), data.get("description", ""), data.get("goal", ""),
                     data.get("pack", "ext-web"), scope_text, cons_text,
                     data.get("category_id"), ts, ts))
                self.conn.commit()
                target = cur.lastrowid
        return self.get_template(target)  # type: ignore[return-value]

    def delete_template(self, tid: int) -> bool:
        with self._lock:
            cur = self.conn.execute("DELETE FROM task_templates WHERE id = ?", (tid,))
            self.conn.commit()
            return cur.rowcount > 0

    def archives(self) -> list[dict]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT id, name, archive_path, archived_ts, meta, state FROM task_archives "
                "ORDER BY id DESC").fetchall()
        return [{"id": r[0], "name": r[1], "archive_path": r[2], "archived_ts": r[3],
                 "meta": _json_load(r[4], {}), "state": r[5]} for r in rows]

    def get_archive(self, aid: int) -> dict | None:
        return next((a for a in self.archives() if a["id"] == aid), None)

    def add_archive(self, name: str, archive_path: str, meta: dict) -> dict:
        with self._lock:
            cur = self.conn.execute(
                "INSERT INTO task_archives (name, archive_path, archived_ts, meta) "
                "VALUES (?, ?, ?, ?)",
                (name, archive_path, _now(), json.dumps(meta, ensure_ascii=False)))
            self.conn.commit()
            aid = cur.lastrowid
        return self.get_archive(aid)  # type: ignore[return-value]

    def delete_archive(self, aid: int) -> bool:
        with self._lock:
            cur = self.conn.execute("DELETE FROM task_archives WHERE id = ?", (aid,))
            self.conn.commit()
            return cur.rowcount > 0

    # ---- 对话 ----

    def conversations(self) -> list[dict]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT id, title, engagement, provider, created_ts, updated_ts "
                "FROM conversations ORDER BY updated_ts DESC, id DESC").fetchall()
        return [{"id": r[0], "title": r[1], "engagement": r[2], "provider": r[3],
                 "created_ts": r[4], "updated_ts": r[5]} for r in rows]

    def get_conversation(self, cid: int) -> dict | None:
        return next((c for c in self.conversations() if c["id"] == cid), None)

    def create_conversation(self, title: str = "", engagement: str = "") -> dict:
        ts = _now()
        with self._lock:
            cur = self.conn.execute(
                "INSERT INTO conversations (title, engagement, created_ts, updated_ts) "
                "VALUES (?, ?, ?, ?)", (title or "新对话", engagement, ts, ts))
            self.conn.commit()
            cid = cur.lastrowid
        return self.get_conversation(cid)  # type: ignore[return-value]

    def update_conversation(self, cid: int, title: str | None = None,
                            engagement: str | None = None) -> None:
        current = self.get_conversation(cid)
        if not current:
            return
        with self._lock:
            self.conn.execute(
                "UPDATE conversations SET title = ?, engagement = ?, updated_ts = ? WHERE id = ?",
                (title if title is not None else current["title"],
                 engagement if engagement is not None else current["engagement"],
                 _now(), cid))
            self.conn.commit()

    def delete_conversation(self, cid: int) -> bool:
        with self._lock:
            cur = self.conn.execute("DELETE FROM conversations WHERE id = ?", (cid,))
            self.conn.execute(
                "DELETE FROM conversation_messages WHERE conversation_id = ?", (cid,))
            self.conn.commit()
            return cur.rowcount > 0

    def messages(self, cid: int, limit: int = 200) -> list[dict]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT id, conversation_id, role, content, ts, meta FROM conversation_messages "
                "WHERE conversation_id = ? ORDER BY id DESC LIMIT ?", (cid, limit)).fetchall()
        rows = list(reversed(rows))
        return [{"id": r[0], "conversation_id": r[1], "role": r[2], "content": r[3],
                 "ts": r[4], "meta": _json_load(r[5], {})} for r in rows]

    def add_message(self, cid: int, role: str, content: str, meta: dict | None = None) -> int:
        with self._lock:
            cur = self.conn.execute(
                "INSERT INTO conversation_messages (conversation_id, role, content, ts, meta) "
                "VALUES (?, ?, ?, ?, ?)",
                (cid, role, content, _now(),
                 json.dumps(meta or {}, ensure_ascii=False)))
            self.conn.execute(
                "UPDATE conversations SET updated_ts = ? WHERE id = ?", (_now(), cid))
            self.conn.commit()
            return cur.lastrowid

    # ---- LLM 调用录制 ----

    def add_llm_record(self, *, role: str, provider: str, model: str,
                       engagement: str = "", latency_ms: int = 0,
                       prompt_tokens: int = 0, completion_tokens: int = 0,
                       ok: bool = True, error: str = "",
                       request: str = "", response: str = "") -> int:
        with self._lock:
            cur = self.conn.execute(
                "INSERT INTO llm_records (ts, role, provider, model, engagement, latency_ms, "
                "prompt_tokens, completion_tokens, ok, error, request, response) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (_now(), role, provider, model, engagement, int(latency_ms or 0),
                 int(prompt_tokens or 0), int(completion_tokens or 0), 1 if ok else 0,
                 error[:500], request[:20000], response[:20000]))
            self.conn.commit()
            return cur.lastrowid

    def llm_records(self, *, limit: int = 50, offset: int = 0, q: str = "",
                    provider: str = "", model: str = "", role: str = "",
                    ok: str = "", engagement: str = "") -> dict:
        where, params = [], []
        if q:
            where.append("(request LIKE ? OR response LIKE ? OR model LIKE ? OR error LIKE ?)")
            params.extend([f"%{q}%"] * 4)
        if provider:
            where.append("provider = ?")
            params.append(provider)
        if model:
            where.append("model = ?")
            params.append(model)
        if role:
            where.append("role = ?")
            params.append(role)
        if ok in ("ok", "fail"):
            where.append("ok = ?")
            params.append(1 if ok == "ok" else 0)
        if engagement:
            where.append("engagement = ?")
            params.append(engagement)
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        with self._lock:
            total = self.conn.execute(
                "SELECT COUNT(*) FROM llm_records" + clause, params).fetchone()[0]
            rows = self.conn.execute(
                "SELECT id, ts, role, provider, model, engagement, latency_ms, prompt_tokens, "
                "completion_tokens, ok, error, substr(request, 1, 300), substr(response, 1, 300) "
                "FROM llm_records" + clause + " ORDER BY id DESC LIMIT ? OFFSET ?",
                params + [int(limit), int(offset)]).fetchall()
        items = [
            {"id": r[0], "ts": r[1], "role": r[2], "provider": r[3], "model": r[4],
             "engagement": r[5], "latency_ms": r[6], "prompt_tokens": r[7],
             "completion_tokens": r[8], "ok": bool(r[9]), "error": r[10],
             "request_preview": r[11], "response_preview": r[12]}
            for r in rows
        ]
        return {"items": items, "total": total, "limit": int(limit), "offset": int(offset)}

    def llm_record(self, rid: int) -> dict | None:
        with self._lock:
            r = self.conn.execute(
                "SELECT id, ts, role, provider, model, engagement, latency_ms, prompt_tokens, "
                "completion_tokens, ok, error, request, response FROM llm_records WHERE id = ?",
                (rid,)).fetchone()
        if not r:
            return None
        return {"id": r[0], "ts": r[1], "role": r[2], "provider": r[3], "model": r[4],
                "engagement": r[5], "latency_ms": r[6], "prompt_tokens": r[7],
                "completion_tokens": r[8], "ok": bool(r[9]), "error": r[10],
                "request": r[11], "response": r[12]}

    def delete_llm_records(self, ids: list[int] | None = None) -> int:
        with self._lock:
            if ids:
                marks = ",".join("?" for _ in ids)
                cur = self.conn.execute(
                    f"DELETE FROM llm_records WHERE id IN ({marks})", list(ids))
            else:
                cur = self.conn.execute("DELETE FROM llm_records")
            self.conn.commit()
            return cur.rowcount

    def llm_record_stats(self) -> dict:
        with self._lock:
            rows = self.conn.execute(
                "SELECT provider, model, COUNT(*), SUM(ok), SUM(prompt_tokens), "
                "SUM(completion_tokens) FROM llm_records GROUP BY provider, model").fetchall()
            by_role = self.conn.execute(
                "SELECT role, COUNT(*) FROM llm_records GROUP BY role").fetchall()
            total = self.conn.execute("SELECT COUNT(*) FROM llm_records").fetchone()[0]
        return {
            "total": total,
            "by_model": [
                {"provider": r[0], "model": r[1], "calls": r[2], "errors": r[2] - (r[3] or 0),
                 "prompt_tokens": r[4] or 0, "completion_tokens": r[5] or 0}
                for r in rows
            ],
            "by_role": {r[0] or "?": r[1] for r in by_role},
        }

    # ---- 资产拦截规则（全局 + 任务级） ----

    def _asset_rule_row(self, r) -> dict:
        return {"id": r[0], "kind": r[1], "pattern": r[2], "note": r[3],
                "enabled": bool(r[4]), "created_ts": r[5], "updated_ts": r[6]}

    def asset_rules(self) -> list[dict]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT id, kind, pattern, note, enabled, created_ts, updated_ts "
                "FROM asset_intercept_rules ORDER BY id").fetchall()
        return [self._asset_rule_row(r) for r in rows]

    def save_asset_rule(self, data: dict, rid: int | None = None) -> dict:
        ts = _now()
        with self._lock:
            if rid:
                self.conn.execute(
                    "UPDATE asset_intercept_rules SET kind = ?, pattern = ?, note = ?, "
                    "enabled = ?, updated_ts = ? WHERE id = ?",
                    (data.get("kind", "fuzzy_domain"), data.get("pattern", ""),
                     data.get("note", ""), 1 if data.get("enabled", True) else 0, ts, rid))
                self.conn.commit()
                target = rid
            else:
                cur = self.conn.execute(
                    "INSERT INTO asset_intercept_rules (kind, pattern, note, enabled, "
                    "created_ts, updated_ts) VALUES (?, ?, ?, ?, ?, ?)",
                    (data.get("kind", "fuzzy_domain"), data.get("pattern", ""),
                     data.get("note", ""), 1 if data.get("enabled", True) else 0, ts, ts))
                self.conn.commit()
                target = cur.lastrowid
        return next(r for r in self.asset_rules() if r["id"] == target)

    def delete_asset_rule(self, rid: int) -> bool:
        with self._lock:
            cur = self.conn.execute("DELETE FROM asset_intercept_rules WHERE id = ?", (rid,))
            self.conn.commit()
            return cur.rowcount > 0

    def toggle_asset_rule(self, rid: int, enabled: bool) -> bool:
        with self._lock:
            cur = self.conn.execute(
                "UPDATE asset_intercept_rules SET enabled = ?, updated_ts = ? WHERE id = ?",
                (1 if enabled else 0, _now(), rid))
            self.conn.commit()
            return cur.rowcount > 0

    def task_intercept_rules(self, engagement: str) -> list[dict]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT id, kind, pattern, note, action, enabled, created_ts, updated_ts "
                "FROM task_intercept_rules WHERE engagement = ? ORDER BY id",
                (engagement,)).fetchall()
        return [{"id": r[0], "kind": r[1], "pattern": r[2], "note": r[3],
                 "action": r[4], "enabled": bool(r[5]),
                 "created_ts": r[6], "updated_ts": r[7]} for r in rows]

    def save_task_rule(self, engagement: str, data: dict, rid: int | None = None) -> dict:
        ts = _now()
        with self._lock:
            if rid:
                self.conn.execute(
                    "UPDATE task_intercept_rules SET kind = ?, pattern = ?, note = ?, action = ?, "
                    "enabled = ?, updated_ts = ? WHERE id = ? AND engagement = ?",
                    (data.get("kind", "fuzzy_domain"), data.get("pattern", ""),
                     data.get("note", ""), data.get("action", "block"),
                     1 if data.get("enabled", True) else 0, ts, rid, engagement))
                self.conn.commit()
                target = rid
            else:
                cur = self.conn.execute(
                    "INSERT INTO task_intercept_rules (engagement, kind, pattern, note, action, "
                    "enabled, created_ts, updated_ts) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (engagement, data.get("kind", "fuzzy_domain"), data.get("pattern", ""),
                     data.get("note", ""), data.get("action", "block"),
                     1 if data.get("enabled", True) else 0, ts, ts))
                self.conn.commit()
                target = cur.lastrowid
        return next(r for r in self.task_intercept_rules(engagement) if r["id"] == target)

    def delete_task_rule(self, engagement: str, rid: int) -> bool:
        with self._lock:
            cur = self.conn.execute(
                "DELETE FROM task_intercept_rules WHERE id = ? AND engagement = ?",
                (rid, engagement))
            self.conn.commit()
            return cur.rowcount > 0

    def toggle_task_rule(self, engagement: str, rid: int, enabled: bool) -> bool:
        with self._lock:
            cur = self.conn.execute(
                "UPDATE task_intercept_rules SET enabled = ?, updated_ts = ? "
                "WHERE id = ? AND engagement = ?",
                (1 if enabled else 0, _now(), rid, engagement))
            self.conn.commit()
            return cur.rowcount > 0


def existing_store() -> PlatformStore | None:
    """仅当平台库文件已存在时打开（读路径不产生副作用）。"""
    path = platform_db_path()
    if not path.exists():
        return None
    return PlatformStore(path)


def _overrides_cache() -> dict[str, dict]:
    store = existing_store()
    if store is None:
        return {}
    try:
        return store.agent_overrides()
    finally:
        store.close()


def agent_override(key: str) -> dict | None:
    """读取某个 agent 的覆盖配置；平台库不存在或未覆盖返回 None。"""
    return _overrides_cache().get(key)


def agent_config(key: str) -> dict:
    ov = agent_override(key) or {}
    cfg = ov.get("config")
    return cfg if isinstance(cfg, dict) else {}


def agent_prompt_override(key: str, field: str = "prompt") -> str | None:
    ov = agent_override(key) or {}
    value = ov.get(field)
    return value if isinstance(value, str) and value.strip() else None


def resource_visible(kind: str, ref: str, agent_key: str) -> bool:
    """资源对某 agent 是否可见（无平台库/无记录默认可见）。"""
    store = existing_store()
    if store is None:
        return True
    try:
        return store.is_visible(kind, ref, agent_key)
    finally:
        store.close()
