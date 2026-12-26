"""平台能力测试（ARTEX 功能对齐）：平台库 / Agent / MCP / 通知 / 分类模板归档 / 对话 / 录制 / 工作空间 / 资产拦截 / 引擎控制。"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from tests.test_artex_port import make_eng


class _PlatformBase(unittest.TestCase):
    def setUp(self):
        from fastapi.testclient import TestClient

        from camty.api import app as app_mod

        self.tmp = tempfile.mkdtemp()
        self.state_dir = Path(self.tmp) / "state"
        self.vault = Path(self.tmp) / "keys.json"
        self._env_keys = ("CAMTY_STATE_DIR", "CAMTY_PANEL_TOKEN", "CAMTY_VAULT",
                          "CAMTY_SKILL_USER_DIR", "CAMTY_TOOLS_FILE", "CAMTY_LLM_RECORD",
                          "CAMTY_WORKSPACE_DIR", "CAMTY_PLATFORM_DB")
        self._old_env = {k: os.environ.get(k) for k in self._env_keys}
        os.environ["CAMTY_STATE_DIR"] = str(self.state_dir)
        os.environ["CAMTY_PANEL_TOKEN"] = "platform-tok"
        os.environ["CAMTY_VAULT"] = str(self.vault)
        os.environ.pop("CAMTY_LLM_RECORD", None)
        os.environ.pop("CAMTY_PLATFORM_DB", None)
        self._old_cwd = os.getcwd()
        os.chdir(self.tmp)  # 面板任务管理以 CWD/engagements 为根
        self.eng = make_eng(self.tmp)
        app_mod._ENGAGEMENTS[self.eng.name] = self.eng
        app_mod._ENGINE_STATE.pop(self.eng.name, None)
        self.app_mod = app_mod
        self.client = TestClient(app_mod.app)
        self.auth = {"Authorization": "Bearer platform-tok"}
        from camty import recorder

        recorder.set_enabled(False)

    def tearDown(self):
        self.app_mod._ENGAGEMENTS.pop(self.eng.name, None)
        self.app_mod._ENGINE_STATE.pop(self.eng.name, None)
        if getattr(self, "_old_cwd", None):
            os.chdir(self._old_cwd)
        for key, value in self._old_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        from camty import recorder

        recorder.set_enabled(None)


class TestPlatformAgents(_PlatformBase):
    def test_builtin_agents_listed(self):
        resp = self.client.get("/api/platform/agents", headers=self.auth)
        self.assertEqual(resp.status_code, 200)
        keys = {a["key"] for a in resp.json()["agents"]}
        self.assertTrue({"planner", "worker", "retester", "goals", "chat"} <= keys)

    def test_agent_prompt_override_and_reset(self):
        from camty.agents_catalog import effective_prompt

        detail = self.client.get("/api/platform/agents/planner", headers=self.auth).json()
        self.assertTrue(detail["builtin"])
        self.assertIn("规划者", detail["default_prompt"])
        # 覆盖提示词
        resp = self.client.put("/api/platform/agents/planner/prompt", headers=self.auth,
                               json={"prompt": "自定义规划提示词 {x}"})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(effective_prompt("planner", "default"), "自定义规划提示词 {x}")
        detail = self.client.get("/api/platform/agents/planner", headers=self.auth).json()
        self.assertEqual(len(detail["versions"]), 1)
        self.assertEqual(detail["prompt"], "自定义规划提示词 {x}")
        # 恢复默认
        resp = self.client.post("/api/platform/agents/planner/prompt/reset", headers=self.auth)
        self.assertEqual(resp.status_code, 200)
        self.assertNotEqual(effective_prompt("planner", "default"), "自定义规划提示词 {x}")

    def test_custom_agent_crud_and_triggers(self):
        resp = self.client.post("/api/platform/agents", headers=self.auth, json={
            "key": "custom-1", "name": "自定义", "description": "d", "prompt": "p"})
        self.assertEqual(resp.status_code, 200)
        # 重名被拒
        self.assertEqual(self.client.post("/api/platform/agents", headers=self.auth,
                                          json={"key": "custom-1"}).status_code, 409)
        # 内置 key 被拒
        self.assertEqual(self.client.post("/api/platform/agents", headers=self.auth,
                                          json={"key": "planner"}).status_code, 409)
        # 触发器
        resp = self.client.post("/api/platform/agents/custom-1/triggers", headers=self.auth,
                                json={"name": "t1", "action": "chat", "interval_seconds": 60})
        self.assertEqual(resp.status_code, 200)
        tid = resp.json()["id"]
        resp = self.client.patch(f"/api/platform/triggers/{tid}", headers=self.auth,
                                 json={"enabled": False})
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(resp.json()["enabled"])
        self.assertEqual(self.client.delete(f"/api/platform/triggers/{tid}",
                                            headers=self.auth).status_code, 200)
        # 删除自定义 agent；内置不可删
        self.assertEqual(self.client.delete("/api/platform/agents/custom-1",
                                            headers=self.auth).status_code, 200)
        self.assertEqual(self.client.delete("/api/platform/agents/planner",
                                            headers=self.auth).status_code, 400)


class TestPlatformMcp(_PlatformBase):
    def test_mcp_crud_and_token_masking(self):
        resp = self.client.post("/api/platform/mcp", headers=self.auth, json={
            "name": "burp", "transport": "http", "url": "http://127.0.0.1:9876/mcp",
            "token": "secret-token-12345"})
        self.assertEqual(resp.status_code, 200)
        servers = self.client.get("/api/platform/mcp", headers=self.auth).json()["servers"]
        self.assertEqual(len(servers), 1)
        self.assertNotIn("token", servers[0])
        self.assertEqual(servers[0]["token_masked"], "secr...2345")
        sid = servers[0]["id"]
        # 编辑留空保留 token
        resp = self.client.put(f"/api/platform/mcp/{sid}", headers=self.auth, json={
            "name": "burp", "transport": "http", "url": "http://127.0.0.1:9877/mcp",
            "token": "", "enabled": True})
        self.assertEqual(resp.status_code, 200)
        from camty import platform

        store = platform.PlatformStore()
        try:
            self.assertEqual(store.get_mcp(sid)["token"], "secret-token-12345")
        finally:
            store.close()
        # 校验
        self.assertEqual(self.client.post("/api/platform/mcp", headers=self.auth,
                                          json={"name": "x", "transport": "http"}).status_code, 400)
        self.assertEqual(self.client.post("/api/platform/mcp", headers=self.auth,
                                          json={"name": "y", "transport": "stdio"}).status_code, 400)
        self.assertEqual(self.client.delete(f"/api/platform/mcp/{sid}",
                                            headers=self.auth).status_code, 200)

    def test_mcp_refresh_uses_discover(self):
        resp = self.client.post("/api/platform/mcp", headers=self.auth, json={
            "name": "srv", "transport": "http", "url": "http://127.0.0.1:1/mcp"})
        sid = resp.json()["server"]["id"]
        with mock.patch("camty.mcpbridge.discover",
                        return_value={"ok": True, "tools": [{"name": "t1"}]}):
            r = self.client.post(f"/api/platform/mcp/{sid}/refresh", headers=self.auth)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["tools"], [{"name": "t1"}])
        tools = self.client.get(f"/api/platform/mcp/{sid}/tools", headers=self.auth).json()
        self.assertEqual(tools["tools"], [{"name": "t1"}])


class TestPlatformNotify(_PlatformBase):
    def test_channel_crud_and_test_delivery(self):
        resp = self.client.post("/api/platform/notify/channels", headers=self.auth, json={
            "name": "hook", "type": "webhook", "url": "http://hook.example/x",
            "min_severity": "high", "events": ["finding"], "engagement": ""})
        self.assertEqual(resp.status_code, 200)
        cid = resp.json()["channel"]["id"]
        with mock.patch("camty.notify.send_channel", return_value=(True, "ok")):
            r = self.client.post(f"/api/platform/notify/channels/{cid}/test", headers=self.auth)
        self.assertTrue(r.json()["ok"])
        deliveries = self.client.get("/api/platform/notify/deliveries", headers=self.auth).json()
        self.assertEqual(len(deliveries["deliveries"]), 1)
        did = deliveries["deliveries"][0]["id"]
        with mock.patch("camty.notify.send_channel", return_value=(True, "ok")):
            r = self.client.post(f"/api/platform/notify/deliveries/{did}/retry", headers=self.auth)
        self.assertTrue(r.json()["ok"])
        self.assertEqual(self.client.delete(f"/api/platform/notify/channels/{cid}",
                                            headers=self.auth).status_code, 200)

    def test_push_findings_includes_platform_channel(self):
        from camty import notify as notify_mod

        self.client.post("/api/platform/notify/channels", headers=self.auth, json={
            "name": "hook", "type": "webhook", "url": "http://hook.example/x",
            "min_severity": "high", "events": ["finding"]})
        captured = {}

        def fake_send(ch, text):
            captured["text"] = text
            return True, "ok"

        with mock.patch.object(notify_mod, "send_channel", side_effect=fake_send):
            results = notify_mod.push_findings(self.eng, [
                {"severity": "high", "target": "a.com", "detail": "x"}])
        self.assertTrue(any(ok for _, ok, _ in results))
        self.assertIn("a.com", captured["text"])
        deliveries = self.client.get("/api/platform/notify/deliveries", headers=self.auth).json()
        self.assertGreaterEqual(len(deliveries["deliveries"]), 1)


class TestPlatformTasks(_PlatformBase):
    def test_categories_templates_meta(self):
        resp = self.client.post("/api/platform/categories", headers=self.auth, json={"name": "比赛"})
        self.assertEqual(resp.status_code, 200)
        cid = resp.json()["category"]["id"]
        self.assertEqual(self.client.post("/api/platform/categories", headers=self.auth,
                                          json={"name": "比赛"}).status_code, 409)
        resp = self.client.post("/api/platform/templates", headers=self.auth, json={
            "name": "web 模板", "pack": "port-pack", "goal": "拿 shell",
            "scope": {"domains": ["example.com"]}, "category_id": cid})
        self.assertEqual(resp.status_code, 200)
        tid = resp.json()["template"]["id"]
        resp = self.client.patch(f"/api/platform/tasks/{self.eng.name}/meta", headers=self.auth,
                                 json={"category_id": cid, "pinned": True})
        self.assertEqual(resp.status_code, 200)
        meta = self.client.get("/api/platform/tasks/meta", headers=self.auth).json()["meta"]
        self.assertEqual(meta[self.eng.name]["category_id"], cid)
        self.assertTrue(meta[self.eng.name]["pinned"])
        # 模板新建交战（使用现成 pack）
        resp = self.client.post("/api/platform/tasks/create", headers=self.auth, json={
            "name": "tpl-made", "template_id": tid})
        self.assertEqual(resp.status_code, 200, resp.text)
        made = Path(self.tmp) / "engagements" / "tpl-made.yaml"
        self.assertTrue(made.is_file())
        made.unlink()
        self.app_mod._ENGAGEMENTS.pop("tpl-made", None)
        self.assertEqual(self.client.delete(f"/api/platform/templates/{tid}",
                                            headers=self.auth).status_code, 200)
        self.assertEqual(self.client.delete(f"/api/platform/categories/{cid}",
                                            headers=self.auth).status_code, 200)

    def test_task_archive_and_restore(self):
        resp = self.client.post(f"/api/platform/tasks/{self.eng.name}/archive", headers=self.auth)
        self.assertEqual(resp.status_code, 200, resp.text)
        arch = resp.json()["archive"]
        zip_path = Path(arch["archive_path"])
        self.assertTrue(zip_path.is_file())
        self.assertFalse(self.eng.cfg_path.exists())
        with zipfile.ZipFile(zip_path) as zf:
            self.assertTrue(any(n.endswith(f"{self.eng.name}.yaml") for n in zf.namelist()))
        # 恢复
        resp = self.client.post(f"/api/platform/task-archives/{arch['id']}/restore",
                                headers=self.auth)
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(self.eng.cfg_path.exists())
        # 清理归档
        self.assertEqual(self.client.delete(f"/api/platform/task-archives/{arch['id']}",
                                            headers=self.auth).status_code, 200)
        self.assertFalse(zip_path.exists())


class TestPlatformChat(_PlatformBase):
    def test_conversation_crud_and_reply(self):
        resp = self.client.post("/api/platform/chat/conversations", headers=self.auth,
                                json={"title": "", "engagement": self.eng.name})
        self.assertEqual(resp.status_code, 200)
        cid = resp.json()["conversation"]["id"]
        with mock.patch("camty.chat.reply", return_value="你好，这是回复") as reply_mock:
            r = self.client.post(f"/api/platform/chat/conversations/{cid}/messages",
                                 headers=self.auth, json={"content": "当前态势？"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["answer"], "你好，这是回复")
        self.assertEqual(len(r.json()["messages"]), 2)
        self.assertEqual(r.json()["conversation"]["title"], "当前态势？")
        reply_mock.assert_called_once()
        # 失败时保留用户消息并返回 503
        with mock.patch("camty.chat.reply", side_effect=RuntimeError("no key")):
            r = self.client.post(f"/api/platform/chat/conversations/{cid}/messages",
                                 headers=self.auth, json={"content": "再问"})
        self.assertEqual(r.status_code, 503)
        msgs = self.client.get(f"/api/platform/chat/conversations/{cid}",
                               headers=self.auth).json()["messages"]
        self.assertEqual(msgs[-1]["role"], "user")
        self.assertEqual(self.client.delete(f"/api/platform/chat/conversations/{cid}",
                                            headers=self.auth).status_code, 200)


class TestPlatformLlmRecording(_PlatformBase):
    def test_recording_toggle_and_record_capture(self):
        from camty.llm.router import LLMRouter, ProviderConfig

        resp = self.client.post("/api/platform/llm/recording", headers=self.auth,
                                json={"enabled": True})
        self.assertTrue(resp.json()["enabled"])
        router = LLMRouter.__new__(LLMRouter)
        router.providers = {"p": ProviderConfig("p", "openai", "http://x", "k", {"decide": "m"})}
        router.vault_path = self.vault
        from camty.llm.router import UsageLog

        router.usage = UsageLog(Path(self.tmp) / "usage.jsonl")
        ok_body = {"content": "hi", "tool_calls": [],
                   "usage": {"prompt_tokens": 10, "completion_tokens": 5}}
        with mock.patch.object(LLMRouter, "_chat_openai", return_value=ok_body):
            router.chat("decide", [{"role": "user", "content": "hello"}])
        records = self.client.get("/api/platform/llm/records", headers=self.auth).json()
        self.assertEqual(records["total"], 1)
        item = records["items"][0]
        self.assertEqual(item["model"], "m")
        self.assertTrue(item["ok"])
        self.assertEqual(item["prompt_tokens"], 10)
        detail = self.client.get(f"/api/platform/llm/records/{item['id']}",
                                 headers=self.auth).json()
        self.assertIn("hello", detail["request"])
        self.assertIn("hi", detail["response"])
        stats = self.client.get("/api/platform/llm/records/stats", headers=self.auth).json()
        self.assertEqual(stats["total"], 1)
        # 关闭录制后不再记录
        self.client.post("/api/platform/llm/recording", headers=self.auth, json={"enabled": False})
        with mock.patch.object(LLMRouter, "_chat_openai", return_value=ok_body):
            router.chat("decide", [{"role": "user", "content": "again"}])
        records = self.client.get("/api/platform/llm/records", headers=self.auth).json()
        self.assertEqual(records["total"], 1)
        # 清空
        r = self.client.request("DELETE", "/api/platform/llm/records", headers=self.auth, json={})
        self.assertEqual(r.json()["deleted"], 1)


class TestPlatformWorkspace(_PlatformBase):
    def test_workspace_file_operations(self):
        ws_root = Path(self.tmp) / "ws"
        ws_root.mkdir()
        os.environ["CAMTY_WORKSPACE_DIR"] = str(ws_root)
        self.assertEqual(self.client.get("/api/platform/workspace/list",
                                         headers=self.auth).status_code, 200)
        resp = self.client.post("/api/platform/workspace/mkdir", headers=self.auth,
                                json={"path": "sub"})
        self.assertEqual(resp.status_code, 200)
        resp = self.client.post("/api/platform/workspace/write", headers=self.auth,
                                json={"path": "sub/a.txt", "content": "hello"})
        self.assertEqual(resp.status_code, 200)
        r = self.client.get("/api/platform/workspace/read", headers=self.auth,
                            params={"path": "sub/a.txt"})
        self.assertEqual(r.json()["content"], "hello")
        # 越界拒绝
        self.assertEqual(self.client.get("/api/platform/workspace/read", headers=self.auth,
                                         params={"path": "../keys.json"}).status_code, 400)
        self.assertEqual(self.client.post("/api/platform/workspace/write", headers=self.auth,
                                          json={"path": "../evil.txt", "content": "x"}).status_code, 400)
        # 上传（multipart）
        r = self.client.post("/api/platform/workspace/upload", headers=self.auth,
                             params={"path": "sub"},
                             files={"file": ("up.bin", b"\x00\x01data", "application/octet-stream")})
        self.assertEqual(r.status_code, 200)
        self.assertTrue((ws_root / "sub" / "up.bin").is_file())
        # 下载
        r = self.client.get("/api/platform/workspace/download", headers=self.auth,
                            params={"path": "sub/a.txt"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.content, b"hello")
        # 删除
        r = self.client.delete("/api/platform/workspace/delete", headers=self.auth,
                               params={"path": "sub"})
        self.assertEqual(r.status_code, 200)
        self.assertFalse((ws_root / "sub").exists())


class TestAssetIntercept(_PlatformBase):
    def test_global_rule_blocks_scope_target(self):
        from camty.agent.state import Engagement
        from camty.guardrail.scope import ScopeError

        resp = self.client.post("/api/platform/asset-rules", headers=self.auth, json={
            "kind": "fuzzy_domain", "pattern": "example", "note": "禁测"})
        self.assertEqual(resp.status_code, 200)
        rid = resp.json()["rule"]["id"]
        eng = Engagement(self.eng.cfg_path)
        with self.assertRaises(ScopeError) as ctx:
            eng.scope.require("example.com")
        self.assertIn("资产拦截", str(ctx.exception))
        # 停用后放行
        self.client.post(f"/api/platform/asset-rules/{rid}/toggle", headers=self.auth,
                         json={"enabled": False})
        eng = Engagement(self.eng.cfg_path)
        eng.scope.require("example.com")
        self.client.delete(f"/api/platform/asset-rules/{rid}", headers=self.auth)

    def test_task_rule_allow_overrides_global_block(self):
        from camty.agent.state import Engagement
        from camty.guardrail.scope import ScopeError

        self.client.post("/api/platform/asset-rules", headers=self.auth, json={
            "kind": "fuzzy_domain", "pattern": "example", "note": "全局禁测"})
        resp = self.client.post(f"/api/engagements/{self.eng.name}/intercept-rules",
                                headers=self.auth, json={
                                    "kind": "exact_domain", "pattern": "example.com",
                                    "action": "allow", "note": "放行主域"})
        self.assertEqual(resp.status_code, 200)
        eng = Engagement(self.eng.cfg_path)
        eng.scope.require("example.com")
        with self.assertRaises(ScopeError):
            eng.scope.require("sub.example.com")
        rules = self.client.get(f"/api/engagements/{self.eng.name}/intercept-rules",
                                headers=self.auth).json()["rules"]
        self.assertEqual(len(rules), 1)
        self.client.delete(f"/api/platform/asset-rules/{rules[0]['id']}", headers=self.auth) if False else None
        # 清理全局规则
        from camty import platform

        store = platform.PlatformStore()
        try:
            for r in store.asset_rules():
                store.delete_asset_rule(r["id"])
            for r in store.task_intercept_rules(self.eng.name):
                store.delete_task_rule(self.eng.name, r["id"])
        finally:
            store.close()


class TestEngagementExtras(_PlatformBase):
    def test_goals_and_constraints(self):
        resp = self.client.post(f"/api/engagements/{self.eng.name}/goals", headers=self.auth,
                                json={"text": "拿到管理员会话", "done_when": "verified"})
        self.assertEqual(resp.status_code, 200)
        gid = resp.json()["goal"]["id"]
        goals = self.client.get(f"/api/engagements/{self.eng.name}/goals", headers=self.auth).json()
        self.assertEqual(len(goals["goals"]), 1)
        resp = self.client.patch(f"/api/engagements/{self.eng.name}/goals/{gid}", headers=self.auth,
                                 json={"text": "更新后的目标"})
        self.assertEqual(resp.json()["goal"]["text"], "更新后的目标")
        resp = self.client.post(f"/api/engagements/{self.eng.name}/constraints", headers=self.auth,
                                json={"type": "deny", "rule": "不扫描 80/8080 以外端口"})
        self.assertEqual(resp.status_code, 200)
        cid = resp.json()["constraint"]["id"]
        from camty.agent.state import Engagement
        from camty.agent.goals import constraints_prompt

        reloaded = Engagement(self.eng.cfg_path)
        self.assertIn("不扫描 80/8080 以外端口", constraints_prompt(reloaded.cfg))
        self.assertEqual(self.client.delete(f"/api/engagements/{self.eng.name}/constraints/{cid}",
                                            headers=self.auth).status_code, 200)
        self.assertEqual(self.client.delete(f"/api/engagements/{self.eng.name}/goals/{gid}",
                                            headers=self.auth).status_code, 200)

    def test_finding_patch_and_delete(self):
        fid = self.eng.ledger.add(kind="vuln", target="https://a.example.com", detail="d",
                                  severity="low", verified=False)
        self.eng.save_state()
        resp = self.client.patch(f"/api/engagements/{self.eng.name}/findings/{fid}",
                                 headers=self.auth, json={"severity": "high", "verified": True,
                                                          "disposal": "fixed"})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["finding"]["severity"], "high")
        self.assertTrue(resp.json()["finding"]["verified"])
        self.assertEqual(self.client.patch(f"/api/engagements/{self.eng.name}/findings/{fid}",
                                           headers=self.auth,
                                           json={"severity": "bogus"}).status_code, 400)
        self.assertEqual(self.client.delete(f"/api/engagements/{self.eng.name}/findings/{fid}",
                                            headers=self.auth).status_code, 200)
        self.assertEqual(len(self.eng.ledger.findings), 0)

    def test_engine_control_stop_sets_flag(self):
        resp = self.client.post(f"/api/engagements/{self.eng.name}/control", headers=self.auth,
                                json={"action": "stop"})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["status"], "stopped")
        from camty.agent.state import Engagement

        reloaded = Engagement(self.eng.cfg_path)
        self.assertTrue(reloaded.context.get("stop_requested"))
        # 引擎循环识别停止标记
        from camty.agent.engine import Engine

        engine = Engine(reloaded)
        self.assertTrue(engine._should_stop())
        self.assertEqual(self.client.post(f"/api/engagements/{self.eng.name}/control",
                                          headers=self.auth,
                                          json={"action": "bogus"}).status_code, 400)

    def test_traffic_clear(self):
        log = self.eng.dir / "traffic" / "traffic.jsonl"
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_text("\n".join(json.dumps({"host": h, "method": "GET", "path": "/"})
                                 for h in ("a.com", "b.com", "a.com")) + "\n", encoding="utf-8")
        resp = self.client.delete(f"/api/engagements/{self.eng.name}/traffic",
                                  headers=self.auth, params={"host": "a.com"})
        self.assertEqual(resp.json()["deleted"], 2)
        remaining = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual([r["host"] for r in remaining], ["b.com"])
        resp = self.client.delete(f"/api/engagements/{self.eng.name}/traffic", headers=self.auth)
        self.assertEqual(resp.json()["deleted"], 1)
        self.assertFalse(log.exists())

    def test_pending_approval_flow(self):
        import threading
        import time as _time

        from camty.guardrail import pending as pending_mod

        result = {}

        def waiter():
            result["res"] = pending_mod.request(self.eng.name, "browser-action",
                                                {"url": "https://a.example.com"}, "desc", timeout=5)

        t = threading.Thread(target=waiter)
        t.start()
        for _ in range(100):
            items = self.client.get("/api/platform/pending", headers=self.auth).json()["pending"]
            if items:
                break
            _time.sleep(0.02)
        self.assertEqual(len(items), 1)
        rid = items[0]["id"]
        resp = self.client.post(f"/api/platform/pending/{rid}", headers=self.auth,
                                json={"approve": True, "reason": "ok"})
        self.assertEqual(resp.status_code, 200)
        t.join(timeout=5)
        self.assertEqual(result["res"], (True, "ok"))


class TestSkillFilesAndToolOverrides(_PlatformBase):
    def test_user_skill_file_management(self):
        os.environ["CAMTY_SKILL_USER_DIR"] = str(Path(self.tmp) / "user-skills")
        self.client.post("/api/system/skills", headers=self.auth, json={
            "name": "my-skill", "description": "d", "body": "body"})
        files = self.client.get("/api/platform/skills/my-skill/files", headers=self.auth).json()
        self.assertTrue(any(f["path"] == "SKILL.md" for f in files["files"]))
        r = self.client.put("/api/platform/skills/my-skill/files/scripts/run.py", headers=self.auth,
                            json={"content": "print(1)\n"})
        self.assertEqual(r.status_code, 200)
        r = self.client.get("/api/platform/skills/my-skill/files/scripts/run.py", headers=self.auth)
        self.assertEqual(r.json()["content"], "print(1)\n")
        # 内置技能只读
        r = self.client.put("/api/platform/skills/api-security/files/scripts/x.py",
                            headers=self.auth, json={"content": "x"})
        self.assertEqual(r.status_code, 400)
        # 路径穿越
        r = self.client.get("/api/platform/skills/my-skill/files/../../etc/passwd",
                            headers=self.auth)
        self.assertIn(r.status_code, (400, 404))
        r = self.client.delete("/api/platform/skills/my-skill/files/scripts/run.py",
                               headers=self.auth)
        self.assertEqual(r.status_code, 200)

    def test_tool_description_override_reaches_tool_def(self):
        from camty.adapters.registry import REGISTRY

        resp = self.client.put("/api/platform/tools/overrides/nuclei", headers=self.auth,
                               json={"description": "自定义说明"})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(REGISTRY["nuclei"].tool_def()["function"]["description"], "自定义说明")
        resp = self.client.put("/api/platform/tools/overrides/nuclei", headers=self.auth,
                               json={"description": ""})
        self.assertEqual(resp.status_code, 200)
        self.assertNotEqual(REGISTRY["nuclei"].tool_def()["function"]["description"], "自定义说明")


class TestSkillImport(_PlatformBase):
    def setUp(self):
        super().setUp()
        self.skill_root = Path(self.tmp) / "user-skills"
        os.environ["CAMTY_SKILL_USER_DIR"] = str(self.skill_root)

    def _zip(self, entries: dict) -> bytes:
        import io
        import zipfile

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for name, data in entries.items():
                zf.writestr(name, data)
        return buf.getvalue()

    def _post_zip(self, data: bytes, overwrite: bool = False):
        return self.client.post(
            "/api/platform/skills/import", headers=self.auth,
            params={"overwrite": "true" if overwrite else "false"},
            files={"file": ("skill.zip", data, "application/zip")})

    def _post_md(self, text: str, filename: str = "my-skill.md", overwrite: bool = False):
        return self.client.post(
            "/api/platform/skills/import", headers=self.auth,
            params={"overwrite": "true" if overwrite else "false"},
            files={"file": (filename, text.encode("utf-8"), "text/markdown")})

    def test_import_zip_extracts_skill_tree(self):
        skill_md = "\n".join([
            "---", "name: zip-skill", "description: ZIP 导入技能", "---", "",
            "# 正文", "步骤", ""])
        data = self._zip({
            "zip-skill/SKILL.md": skill_md.encode("utf-8"),
            "zip-skill/references/notes.md": b"# notes\n",
            "zip-skill/scripts/check.py": b"print('hi')\n",
            "__MACOSX/zip-skill/._SKILL.md": b"junk",
            "other/ignore.txt": b"ignored",
        })
        resp = self._post_zip(data)
        self.assertEqual(resp.status_code, 200, resp.text)
        body = resp.json()
        self.assertEqual(len(body["imported"]), 1)
        item = body["imported"][0]
        self.assertEqual(item["name"], "zip-skill")
        self.assertEqual(item["files"], 3)
        self.assertEqual(item["description"], "ZIP 导入技能")
        target = self.skill_root / "zip-skill"
        self.assertTrue((target / "SKILL.md").is_file())
        self.assertTrue((target / "references" / "notes.md").is_file())
        self.assertTrue((target / "scripts" / "check.py").is_file())
        self.assertFalse((target / "other").exists())
        self.assertTrue((target / ".user").is_file())
        skills = self.client.get("/api/system/skills", headers=self.auth).json()["skills"]
        self.assertTrue(any(s["dir"] == "zip-skill" and s["user"] for s in skills))

    def test_import_zip_root_skill_md(self):
        data = self._zip({
            "SKILL.md": ("---\nname: flat-skill\ndescription: root\n---\n\nbody").encode("utf-8"),
            "extra.txt": b"x",
        })
        resp = self._post_zip(data)
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertEqual(resp.json()["imported"][0]["name"], "flat-skill")
        self.assertTrue((self.skill_root / "flat-skill" / "extra.txt").is_file())

    def test_import_zip_uses_dir_name_when_no_frontmatter(self):
        data = self._zip({"folder-skill/SKILL.md": "# 标题\n\n第一行说明\n".encode("utf-8")})
        resp = self._post_zip(data)
        self.assertEqual(resp.status_code, 200, resp.text)
        item = resp.json()["imported"][0]
        self.assertEqual(item["name"], "folder-skill")
        self.assertEqual(item["description"], "标题")

    def test_import_zip_rejects_bad_archives(self):
        r = self._post_zip(self._zip({"a/readme.txt": b"x"}))
        self.assertEqual(r.status_code, 400)
        self.assertIn("SKILL.md", r.json()["detail"])
        r = self._post_zip(self._zip({"../evil/SKILL.md": b"x"}))
        self.assertEqual(r.status_code, 400)
        self.assertIn("非法路径", r.json()["detail"])
        r = self._post_zip(b"not a zip")
        self.assertEqual(r.status_code, 400)
        r = self.client.post("/api/platform/skills/import", headers=self.auth,
                             files={"file": ("evil.exe", b"x", "application/octet-stream")})
        self.assertEqual(r.status_code, 400)

    def test_import_markdown_with_and_without_frontmatter(self):
        r = self._post_md("---\nname: md-skill\ndescription: MD 导入\n---\n\n# 正文\n1. 步骤")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["imported"][0]["name"], "md-skill")
        md = (self.skill_root / "md-skill" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("name: md-skill", md)
        self.assertIn("# 正文", md)
        r = self._post_md("# 我的检查清单\n\n第一步", filename="plain-skill.md")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["imported"][0]["name"], "plain-skill")
        md = (self.skill_root / "plain-skill" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("name: plain-skill", md)
        self.assertIn("我的检查清单", md)

    def test_import_conflicts_and_overwrite(self):
        md = "---\nname: dup-skill\ndescription: d\n---\n\nv1"
        self.assertEqual(self._post_md(md).status_code, 200)
        r = self._post_md(md.replace("v1", "v2"))
        self.assertEqual(r.status_code, 409)
        r = self._post_md(md.replace("v1", "v2"), overwrite=True)
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json()["imported"][0]["overwritten"])
        self.assertIn("v2", (self.skill_root / "dup-skill" / "SKILL.md").read_text(encoding="utf-8"))
        r = self._post_md("---\nname: api-security\ndescription: x\n---\n\ny", overwrite=True)
        self.assertEqual(r.status_code, 409)

    def test_import_multiple_files_partial_success(self):
        data = self._zip({"ok-skill/SKILL.md":
                          ("---\nname: ok-skill\ndescription: ok\n---\n\nbody").encode("utf-8")})
        r = self.client.post(
            "/api/platform/skills/import", headers=self.auth,
            files=[("file", ("ok.zip", data, "application/zip")),
                   ("file", ("bad.zip", b"broken", "application/zip"))])
        self.assertEqual(r.status_code, 200, r.text)
        body = r.json()
        self.assertEqual(len(body["imported"]), 1)
        self.assertEqual(len(body["errors"]), 1)

    def test_imported_skill_is_retrievable_by_lookup(self):
        from camty.adapters.skill_lookup import SkillLookupAdapter

        data = self._zip({
            "lookup-skill/SKILL.md": ("---\nname: lookup-skill\ndescription: 越权测试专用\n---\n\n"
                                      "# 越权测试\n检查 IDOR 与强制浏览。").encode("utf-8")})
        self.assertEqual(self._post_zip(data).status_code, 200)
        result = SkillLookupAdapter().run({"name": "lookup-skill"}, None)
        self.assertIn("lookup-skill", result.summary)
        self.assertTrue(result.data["hits"])


if __name__ == "__main__":
    unittest.main()
