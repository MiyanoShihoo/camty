"""平台层测试：playbook 命中、报告引擎、vault 加密、LLM 消息格式转换。"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

from camty.knowledge.playbooks import PlaybookLibrary
from camty.llm.router import LLMRouter
from camty.llm.vault import HAS_CRYPTO, decrypt_text, encrypt_text

PACK = {
    "name": "test-pack",
    "title": "测试包",
    "phases": [{"id": "p1", "title": "t", "steps": [{"adapter": "subfinder", "args": {"domain": "{root_domain}"}}]}],
}
CFG = {
    "name": "plat-eng",
    "pack": "test-pack",
    "root_domain": "example.com",
    "scope": {"domains": ["example.com"], "min_interval_seconds": 0},
}


def make_engagement(tmp: str) -> Path:
    root = Path(tmp)
    (root / "packs" / "test-pack").mkdir(parents=True, exist_ok=True)
    (root / "packs" / "test-pack" / "pack.yaml").write_text(yaml.safe_dump(PACK), encoding="utf-8")
    (root / "engagements").mkdir(exist_ok=True)
    cfg = root / "engagements" / "plat-eng.yaml"
    cfg.write_text(yaml.safe_dump(CFG), encoding="utf-8")
    return cfg


class TestPlaybooks(unittest.TestCase):
    def test_match_tech(self):
        with tempfile.TemporaryDirectory() as tmp:
            pb = Path(tmp) / "pb.yaml"
            pb.write_text(
                "name: wp\ntitle: 测试手册\nmatch:\n  tech:\n    - WordPress\nactions:\n  - 检查 wp-login.php\n",
                encoding="utf-8",
            )
            lib = PlaybookLibrary(root=tmp)
            self.assertEqual(len(lib.match_tech({"http://x": ["WordPress", "PHP"]})), 1)
            self.assertEqual(lib.match_tech({"http://x": ["Nginx"]}), [])
            prompt = PlaybookLibrary.as_prompt(lib.items[0])
            self.assertIn("[战术手册命中] wp", prompt)
            self.assertIn("wp-login.php", prompt)


class TestReport(unittest.TestCase):
    def test_write_and_compare(self):
        from camty.agent.state import Engagement
        from camty.report import compare, write_report

        tmp_a = tempfile.TemporaryDirectory()
        tmp_b = tempfile.TemporaryDirectory()
        eng_a = eng_b = None
        try:
            eng_a = Engagement(make_engagement(tmp_a.name))
            eng_a.ledger.add("vuln", "https://x.com", "finding-old", severity="high", verified=True)
            eng_b = Engagement(make_engagement(tmp_b.name))
            eng_b.ledger.add("vuln", "https://x.com", "finding-old", severity="high", verified=True)
            eng_b.ledger.add("vuln", "https://y.com", "finding-new", severity="critical", verified=True)
            path = write_report(eng_b)
            self.assertTrue(Path(path).exists())
            content = Path(path).read_text(encoding="utf-8")
            self.assertIn("finding-new", content)
            self.assertIn("交战报告", content)
            diff = compare(eng_a, eng_b)
            self.assertEqual(len(diff["new"]), 1)
            self.assertEqual(diff["new"][0]["detail"], "finding-new")
            self.assertEqual(len(diff["fixed"]), 0)
            self.assertEqual(len(diff["common"]), 1)
        finally:
            for eng in (eng_a, eng_b):
                if eng is not None:
                    eng.close()
            tmp_a.cleanup()
            tmp_b.cleanup()


@unittest.skipUnless(HAS_CRYPTO, "cryptography 未安装")
class TestVault(unittest.TestCase):
    def test_roundtrip(self):
        blob = encrypt_text('{"deepseek": {"api_key": "sk-123"}}', "master-pass")
        self.assertTrue(blob["encrypted"])
        self.assertEqual(decrypt_text(blob, "master-pass"), '{"deepseek": {"api_key": "sk-123"}}')

    def test_wrong_master(self):
        from cryptography.fernet import InvalidToken

        blob = encrypt_text("secret", "right")
        with self.assertRaises(InvalidToken):
            decrypt_text(blob, "wrong")

    def test_router_encrypted_vault(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp) / "keys.json"
            with mock.patch.dict("os.environ", {"CAMTY_MASTER_KEY": "mp"}):
                router = LLMRouter(vault_path=vault)
                router.set_provider("deepseek", "openai", "https://api.deepseek.com/v1", "sk-x",
                                   {"decide": "deepseek-chat"})
                self.assertTrue(vault.read_text(encoding="utf-8").startswith("{\n  \"encrypted\""))
                reloaded = LLMRouter(vault_path=vault)
                cfg, model = reloaded.resolve("decide")
                self.assertEqual(cfg.name, "deepseek")
                self.assertEqual(model, "deepseek-chat")

    def test_no_downgrade_to_plaintext(self):
        from camty.llm.router import LLMError

        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp) / "keys.json"
            with mock.patch.dict("os.environ", {"CAMTY_MASTER_KEY": "mp"}):
                LLMRouter(vault_path=vault).set_provider("d", "openai", "http://x/v1", "k", {})
                router = LLMRouter(vault_path=vault)
            env = {k: v for k, v in __import__("os").environ.items() if k != "CAMTY_MASTER_KEY"}
            with mock.patch.dict("os.environ", env, clear=True):
                with self.assertRaises(LLMError):
                    router.save()


class TestRouterMessageFormat(unittest.TestCase):
    def test_openai_conversion(self):
        msg = LLMRouter._to_openai_msg(
            {"role": "assistant", "content": "hi", "tool_calls": [{"id": "1", "name": "t", "arguments": {"a": 1}}]}
        )
        self.assertEqual(msg["role"], "assistant")
        self.assertEqual(msg["tool_calls"][0]["function"]["name"], "t")
        self.assertEqual(msg["tool_calls"][0]["id"], "1")
        tool_msg = LLMRouter._to_openai_msg({"role": "tool", "tool_call_id": "1", "content": "out"})
        self.assertEqual(tool_msg["role"], "tool")
        self.assertEqual(tool_msg["tool_call_id"], "1")

    def test_anthropic_conversion(self):
        messages = [
            {"role": "system", "content": "sys"},
            {"role": "user", "content": "go"},
            {"role": "assistant", "content": "", "tool_calls": [{"id": "tu1", "name": "t", "arguments": {"a": 1}}]},
            {"role": "tool", "tool_call_id": "tu1", "content": "result1"},
            {"role": "tool", "tool_call_id": "tu1", "content": "result2"},
        ]
        out = LLMRouter._to_anthropic_msgs(messages)
        self.assertEqual(out[0], {"role": "user", "content": "go"})
        self.assertEqual(out[1]["role"], "assistant")
        self.assertEqual(out[1]["content"][-1]["type"], "tool_use")
        # 连续 tool 结果应合并进同一条 user 消息（Anthropic 要求紧跟 tool_use）
        self.assertEqual(out[2]["role"], "user")
        self.assertEqual(len(out[2]["content"]), 2)
        self.assertEqual(out[2]["content"][0]["type"], "tool_result")




class FakeHTTPResponse:
    def __init__(self, body: dict):
        self._data = json.dumps(body).encode("utf-8")

    def read(self):
        return self._data

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class TestResponsesProtocol(unittest.TestCase):
    def test_input_conversion(self):
        items = LLMRouter._to_responses_input(
            [
                {"role": "system", "content": "sys"},
                {"role": "user", "content": "go"},
                {"role": "assistant", "content": "", "tool_calls": [
                    {"id": "fc_1", "name": "subfinder", "arguments": {"domain": "x.com"}}
                ]},
                {"role": "tool", "tool_call_id": "fc_1", "content": "out"},
            ]
        )
        self.assertEqual(items[0], {"role": "system", "content": "sys"})
        self.assertEqual(items[2], {"type": "function_call", "call_id": "fc_1", "name": "subfinder",
                                    "arguments": '{"domain": "x.com"}'})
        self.assertEqual(items[3], {"type": "function_call_output", "call_id": "fc_1", "output": "out"})

    def test_parse_output(self):
        body = {
            "output": [
                {"type": "message", "role": "assistant",
                 "content": [{"type": "output_text", "text": "hi"}]},
                {"type": "function_call", "call_id": "fc_9", "name": "nuclei",
                 "arguments": '{"hosts": ["https://a.com"]}'},
            ]
        }
        out = LLMRouter._parse_responses_output(body)
        self.assertEqual(out["content"], "hi")
        self.assertEqual(out["tool_calls"][0]["id"], "fc_9")
        self.assertEqual(out["tool_calls"][0]["arguments"], {"hosts": ["https://a.com"]})

    def test_chat_responses_mocked(self):
        import camty.llm.router as rt
        from camty.llm.router import ProviderConfig

        body = {"output": [
            {"type": "function_call", "call_id": "fc_1", "name": "subfinder",
             "arguments": '{"domain": "example.com"}'},
        ]}
        with tempfile.TemporaryDirectory() as tmp:
            router = LLMRouter(vault_path=Path(tmp) / "none.json")
            router.providers["oai"] = ProviderConfig(
                "oai", "responses", "https://api.openai.com/v1", "sk-x", {"decide": "gpt-4.1"}
            )
            # _post 优先走 http_fp.fetch（curl_cffi），mock 必须打到同一入口，
            # 否则 mock 不生效、测试用假 key 真实发起 HTTP（返回值约定：(text, status)）。
            # 该用例覆盖非流式路径，显式固定 LLM_STREAM=False（A3 起默认走 SSE）。
            with mock.patch.object(rt, "LLM_STREAM", False), \
                 mock.patch("camty.modules.http_fp.fetch",
                            return_value=(json.dumps(body), 200)) as fake_fetch:
                out = router.chat("decide", [{"role": "user", "content": "go"}])
        fake_fetch.assert_called_once()
        self.assertEqual(out["tool_calls"][0]["name"], "subfinder")
        self.assertEqual(out["tool_calls"][0]["arguments"], {"domain": "example.com"})


class TestBanner(unittest.TestCase):
    def test_show_contains_status(self):
        import contextlib
        import io

        from camty import banner as banner_mod

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            banner_mod.show(False)
        text = buf.getvalue()
        self.assertIn("Camty", text)
        self.assertIn("[工具]", text)
        self.assertIn("[模型]", text)

    def test_suppress(self):
        import contextlib
        import io

        from camty import banner as banner_mod

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            banner_mod.show(True)
        self.assertEqual(buf.getvalue(), "")




class TestAuditChain(unittest.TestCase):
    def test_chain_tamper_and_removal(self):
        from camty.guardrail.audit import Audit

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "a.jsonl"
            audit = Audit(path)
            audit.record("t1", {"x": 1})
            audit.record("t2", {"x": 2}, ok=False, note="n")
            ok, bad = audit.verify()
            self.assertTrue(ok)
            self.assertEqual(len(audit.entries()), 2)

            audit2 = Audit(path)  # 新实例接力续链
            audit2.record("t3", {})
            ok, bad = Audit(path).verify()
            self.assertTrue(ok)
            self.assertEqual(len(audit2.entries()), 3)

            # 篡改中间行 → 断链
            lines = path.read_text(encoding="utf-8").splitlines()
            tampered = json.loads(lines[1])
            tampered["note"] = "hacked"
            lines[1] = json.dumps(tampered, ensure_ascii=False)
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            ok, bad = Audit(path).verify()
            self.assertFalse(ok)
            self.assertEqual(bad, 1)

            # 删除行 → 断链
            lines = path.read_text(encoding="utf-8").splitlines()
            del lines[0]
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            ok, bad = Audit(path).verify()
            self.assertFalse(ok)
            self.assertEqual(bad, 0)


class TestDocxReport(unittest.TestCase):
    def test_write_docx(self):
        import importlib.util

        if importlib.util.find_spec("docx") is None:
            self.skipTest("python-docx 未安装")
        from docx import Document

        from camty.agent.state import Engagement
        from camty.report import write_docx

        tmp = tempfile.TemporaryDirectory()
        eng = None
        try:
            eng = Engagement(make_engagement(tmp.name))
            eng.ledger.add("vuln", "https://x.com", "docx-finding", severity="high", verified=True)
            path = write_docx(eng)
            self.assertTrue(str(path).endswith(".docx"))
            doc = Document(str(path))
            self.assertTrue(any("交战报告" in p.text for p in doc.paragraphs))
            tables = doc.tables
            self.assertEqual(len(tables[0].rows), 2, "表头 + 1 条发现")
            self.assertEqual(tables[0].rows[1].cells[4].text, "docx-finding")
        finally:
            if eng is not None:
                eng.close()
            tmp.cleanup()


# ---------------------------------------------------------------------------
# 上游 429 限流治理：全局节流 + 429 退避重试 + 自适应间隔（第七轮实录）
# ---------------------------------------------------------------------------

class TestLLMThrottle(unittest.TestCase):
    """上游 429 限流治理：全局节流 + 429 退避重试 + 自适应间隔（第七轮实录）。"""

    OK = {"choices": [{"message": {"content": "ok"}}], "usage": {}}

    def _router(self, min_interval: float = 0.05):
        import camty.llm.router as rt

        with mock.patch.object(rt, "DEFAULT_LLM_MIN_INTERVAL", min_interval),                 tempfile.TemporaryDirectory() as tmp:
            router = rt.LLMRouter(vault_path=Path(tmp) / "none.json")
        router.providers["oai"] = rt.ProviderConfig(
            "oai", "openai", "https://api.example.com/v1", "sk-x", {"decide": "gpt"})
        return router

    def test_throttle_spacing(self):
        import time as _t

        import camty.llm.router as rt

        router = self._router(min_interval=0.4)
        with mock.patch.object(rt.LLMRouter, "_post", return_value=dict(self.OK)):
            t0 = _t.monotonic()
            router.chat("decide", [{"role": "user", "content": "a"}])
            router.chat("decide", [{"role": "user", "content": "b"}])
            self.assertGreaterEqual(_t.monotonic() - t0, 0.35,
                                    "相邻两次调用应被全局节流隔开 ≥ min_interval")

    def test_429_backoff_then_success(self):
        import camty.llm.router as rt

        router = self._router(min_interval=0.05)
        calls = []

        def flaky(*args, **kwargs):
            calls.append(1)
            if len(calls) <= 2:
                raise rt.LLMError("HTTP 429: too many requests")
            return dict(self.OK)

        with mock.patch.object(rt.LLMRouter, "_post", side_effect=flaky),                 mock.patch.object(rt, "LLM_429_BACKOFF", 0.05),                 mock.patch.object(rt, "LLM_429_RETRIES", 2):
            out = router.chat("decide", [{"role": "user", "content": "a"}])
        self.assertEqual(out["content"], "ok", "429 退避后应重试成功")
        self.assertEqual(len(calls), 3, "两次 429 后第三次成功（不换候选不放弃）")
        self.assertGreater(router._min_interval, router._base_interval,
                            "429 后节流间隔应自适应拉长")

    def test_interval_recovers_after_success(self):
        router = self._router(min_interval=0.05)
        import camty.llm.router as rt

        with mock.patch.object(rt.LLMRouter, "_post", return_value=dict(self.OK)):
            router.chat("decide", [{"role": "user", "content": "a"}])
        self.assertEqual(router._min_interval, router._base_interval,
                          "成功调用后间隔应回落到基线（不永久惩罚）")

    def test_non_429_error_fails_fast(self):
        import camty.llm.router as rt

        router = self._router(min_interval=0.05)
        calls = []

        def broken(*args, **kwargs):
            calls.append(1)
            raise rt.LLMError("HTTP 500: internal error")

        with mock.patch.object(rt.LLMRouter, "_post", side_effect=broken),                 mock.patch.object(rt, "LLM_429_BACKOFF", 0.05):
            with self.assertRaises(rt.LLMError):
                router.chat("decide", [{"role": "user", "content": "a"}])
        self.assertEqual(len(calls), 1, "非 429 错误不进退避重试（走池退避原语义）")


# ---------------------------------------------------------------------------
# LLM 池韧性（R7 批次 B，对齐 ARTEX llmpool）：真额度耗尽 vs 瞬时限流 二分 +
# 熔断注册表（硬失败立即熔断 / 瞬态 3 连击熔断 / 成功全清 / 全熔断回退链头）
# ---------------------------------------------------------------------------

def make_pool_router(names=("main", "backup")):
    """多候选 router：候选按 names 顺序注册（第一个为链头），_post 由用例打 mock。"""
    import camty.llm.router as rt

    with mock.patch.object(rt, "DEFAULT_LLM_MIN_INTERVAL", 0.05), \
         tempfile.TemporaryDirectory() as tmp:
        router = rt.LLMRouter(vault_path=Path(tmp) / "none.json")
    for name in names:
        router.providers[name] = rt.ProviderConfig(
            name, "openai", f"https://{name}.example/v1", f"sk-{name}", {"decide": name})
    return router


class TestQuotaBifurcation(unittest.TestCase):
    """真额度耗尽（立即换候选）vs 瞬时限流（同 provider 退避重试）二分。"""

    OK = {"choices": [{"message": {"content": "ok"}}], "usage": {}}
    QUOTA_MSG = "HTTP 429: insufficient_quota, billing balance is zero"
    RATE_MSG = "HTTP 429: rate limit exceeded (rpm)"

    def test_quota_exhausted_switches_immediately(self):
        import time as _t

        import camty.llm.router as rt

        router = make_pool_router()
        calls = {"main": 0, "backup": 0}

        def fake_post(url, *args, **kwargs):
            if "main.example" in url:
                calls["main"] += 1
                raise rt.LLMError(self.QUOTA_MSG)
            calls["backup"] += 1
            return dict(self.OK)

        with mock.patch.object(rt.LLMRouter, "_post", side_effect=fake_post), \
             mock.patch.object(rt, "LLM_429_BACKOFF", 20.0):
            t0 = _t.monotonic()
            out = router.chat("decide", [{"role": "user", "content": "a"}])
        self.assertEqual(out["content"], "ok")
        self.assertEqual(calls["main"], 1, "真额度耗尽不做同 provider 退避重试（立即换候选）")
        self.assertEqual(calls["backup"], 1)
        self.assertLess(_t.monotonic() - t0, 5.0, "无 20s 退避干等（BACKOFF=20 未被睡）")

    def test_transient_rate_limit_keeps_backoff(self):
        import camty.llm.router as rt

        router = make_pool_router(("main",))
        calls = []

        def flaky(*args, **kwargs):
            calls.append(1)
            if len(calls) <= 2:
                raise rt.LLMError(self.RATE_MSG)
            return dict(self.OK)

        with mock.patch.object(rt.LLMRouter, "_post", side_effect=flaky), \
             mock.patch.object(rt, "LLM_429_BACKOFF", 0.05), \
             mock.patch.object(rt, "LLM_429_RETRIES", 2):
            out = router.chat("decide", [{"role": "user", "content": "a"}])
        self.assertEqual(out["content"], "ok")
        self.assertEqual(len(calls), 3, "瞬时限流仍走同 provider 退避重试（现有语义回归）")

    def test_quota_classifier(self):
        import camty.llm.router as rt

        for msg in (self.QUOTA_MSG, "HTTP 402: payment required",
                    "您的账户余额不足，请充值", "额度已用完，请联系管理员"):
            self.assertTrue(rt._is_quota_exhausted(msg), f"应为真额度耗尽: {msg}")
        # 披着 quota 外衣的瞬时限速（含 rate limit/rpm/tpm 措辞）→ 不算额度耗尽
        for msg in (self.RATE_MSG, "HTTP 429: too many requests",
                    "HTTP 402: billing hard limit reached, but rate limit active (rpm)",
                    "HTTP 500: internal error", "HTTP 401: unauthorized"):
            self.assertFalse(rt._is_quota_exhausted(msg), f"不应判为额度耗尽: {msg}")


class TestCircuitBreaker(unittest.TestCase):
    """熔断注册表：硬失败立即熔断、瞬态 3 连击熔断、成功全清、全熔断回退链头。"""

    OK = {"choices": [{"message": {"content": "ok"}}], "usage": {}}
    QUOTA_MSG = "HTTP 402: insufficient_quota, billing balance is zero"
    RATE_MSG = "HTTP 429: rate limit exceeded"

    def test_hard_failure_trips_and_is_skipped(self):
        import time as _t

        import camty.llm.router as rt

        router = make_pool_router()
        calls = {"main": 0, "backup": 0}

        def fake_post(url, *args, **kwargs):
            if "main.example" in url:
                calls["main"] += 1
                raise rt.LLMError(self.QUOTA_MSG)
            calls["backup"] += 1
            return dict(self.OK)

        with mock.patch.object(rt.LLMRouter, "_post", side_effect=fake_post):
            out = router.chat("decide", [{"role": "user", "content": "a"}])
            self.assertEqual(out["content"], "ok")
            self.assertGreater(router._breaker["main"]["open_until"], _t.monotonic(),
                               "硬失败（额度耗尽）应立即熔断")
            out2 = router.chat("decide", [{"role": "user", "content": "b"}])
            self.assertEqual(out2["content"], "ok")
        self.assertEqual(calls["main"], 1, "冷却期内主候选被跳过（不再增长）")
        self.assertEqual(calls["backup"], 2)

    def test_transient_needs_three_consecutive(self):
        import time as _t

        import camty.llm.router as rt

        router = make_pool_router(("main",))
        calls = []

        def always_limited(*args, **kwargs):
            calls.append(1)
            raise rt.LLMError(self.RATE_MSG)

        with mock.patch.object(rt.LLMRouter, "_post", side_effect=always_limited), \
             mock.patch.object(rt, "LLM_429_BACKOFF", 0.01), \
             mock.patch.object(rt, "LLM_429_RETRIES", 2):
            with self.assertRaises(rt.LLMError):
                router.chat("decide", [{"role": "user", "content": "a"}])
        self.assertEqual(len(calls), 3, "首发 + 2 次退避重试 = 3 次瞬态失败")
        state = router._breaker["main"]
        self.assertEqual(state["trips"], 1, "瞬态连续 3 次才熔断（前 2 次不 trip）")
        self.assertEqual(state["fails"], 0, "熔断时 fails 清零")
        self.assertGreater(state["open_until"], _t.monotonic(), "第 3 次失败后进入冷却")

        # 再来一次 chat：main 冷却中被跳过，直接用次候选（open 生效）
        router.providers["backup"] = rt.ProviderConfig(
            "backup", "openai", "https://backup.example/v1", "sk-b", {"decide": "b"})
        seen = []

        def ok_post(url, *args, **kwargs):
            seen.append(url)
            return dict(self.OK)

        with mock.patch.object(rt.LLMRouter, "_post", side_effect=ok_post):
            out = router.chat("decide", [{"role": "user", "content": "b"}])
        self.assertEqual(out["content"], "ok")
        self.assertEqual(len(seen), 1)
        self.assertIn("backup.example", seen[0], "熔断打开的 main 被跳过")

    def test_success_clears_breaker(self):
        import time as _t

        import camty.llm.router as rt

        router = make_pool_router()
        calls = {"main": 0, "backup": 0}
        mode = {"fail": True}

        def fake_post(url, *args, **kwargs):
            name = "main" if "main.example" in url else "backup"
            calls[name] += 1
            if mode["fail"]:
                raise rt.LLMError(self.QUOTA_MSG)
            return dict(self.OK)

        with mock.patch.object(rt.LLMRouter, "_post", side_effect=fake_post):
            with self.assertRaises(rt.LLMError):
                router.chat("decide", [{"role": "user", "content": "a"}])  # 双双熔断
            mode["fail"] = False
            out = router.chat("decide", [{"role": "user", "content": "b"}])  # 回退链头 → 成功
            self.assertEqual(out["content"], "ok")
            self.assertNotIn("main", router._breaker, "成功一次 → 状态全清")
            self.assertGreater(router._breaker["backup"]["open_until"], _t.monotonic(),
                               "未成功的 backup 仍在冷却")
            out2 = router.chat("decide", [{"role": "user", "content": "c"}])
            self.assertEqual(out2["content"], "ok")
        self.assertEqual(calls["main"], 3, "恢复成功后 main 可再被选中（1 失败 + 2 成功）")
        self.assertEqual(calls["backup"], 1, "冷却中的 backup 被跳过")

    def test_all_open_falls_back_to_head(self):
        import camty.llm.router as rt

        router = make_pool_router()
        calls = {"main": 0, "backup": 0}
        mode = {"fail": True}

        def fake_post(url, *args, **kwargs):
            name = "main" if "main.example" in url else "backup"
            calls[name] += 1
            if mode["fail"]:
                raise rt.LLMError(self.QUOTA_MSG)
            return dict(self.OK)

        with mock.patch.object(rt.LLMRouter, "_post", side_effect=fake_post):
            with self.assertRaises(rt.LLMError):
                router.chat("decide", [{"role": "user", "content": "a"}])  # 两候选都熔断
            mode["fail"] = False
            out = router.chat("decide", [{"role": "user", "content": "b"}])
            self.assertEqual(out["content"], "ok")
        self.assertEqual(calls["main"], 2, "全部熔断仍试原链头（stalling is worse）")
        self.assertEqual(calls["backup"], 1, "回退只试链头，不动第二候选")

    def test_breaker_ladder_climbs(self):
        import time as _t

        import camty.llm.router as rt

        router = make_pool_router(("main",))
        with mock.patch.object(rt, "_BREAKER_LADDER", (10.0, 20.0, 30.0)):
            for rung in (10.0, 20.0, 30.0, 30.0):  # 第 4 次命中末档封顶
                router._trip_breaker("main", "HTTP 401: unauthorized", hard=True)
                self.assertAlmostEqual(
                    router._breaker["main"]["open_until"] - _t.monotonic(),
                    rung, delta=2.0, msg="冷却梯按 trips 爬升，末档封顶")

    def test_bare_instance_and_empty_candidates(self):
        import time as _t

        import camty.llm.router as rt

        empty = rt.LLMRouter.__new__(rt.LLMRouter)
        empty.providers = {}
        with self.assertRaises(rt.LLMError):
            empty.chat("decide", [])  # 空候选路径不触碰任何惰性状态

        with tempfile.TemporaryDirectory() as tmp:
            router = rt.LLMRouter.__new__(rt.LLMRouter)
            router.vault_path = Path(tmp) / "none.json"
            router.usage = rt.UsageLog(Path(tmp) / "usage.jsonl")
            router.providers = {"bare": rt.ProviderConfig(
                "bare", "openai", "https://bare.example/v1", "sk-x", {"decide": "m"})}
            with mock.patch.object(rt, "DEFAULT_LLM_MIN_INTERVAL", 0.05), \
                 mock.patch.object(rt.LLMRouter, "_post", return_value=dict(self.OK)):
                out = router.chat("decide", [{"role": "user", "content": "a"}])
            self.assertEqual(out["content"], "ok", "__new__ 裸构造经惰性初始化可正常调用")
            router._trip_breaker("bare", "HTTP 403: forbidden", hard=True)
            self.assertGreater(router._breaker_open_until("bare"), _t.monotonic(),
                               "熔断注册表同样惰性可用")


class _FakeSSE:
    """urlopen 返回值的替身：bytes 行迭代 + 上下文管理。

    error 非空时在正常行迭代完后抛出（模拟流中连接重置/断读）。
    headers 可指定 Content-Type（模拟非 SSE 响应）。
    """

    def __init__(self, lines, delay=0.0, error=None, headers=None):
        self._lines = [l.encode("utf-8") if isinstance(l, str) else l for l in lines]
        self._delay = delay
        self._error = error
        self.headers = headers if headers is not None else {}

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def __iter__(self):
        for line in self._lines:
            if self._delay:
                import time

                time.sleep(self._delay)
            yield line
        if self._error is not None:
            raise self._error


class _FakeJSONResponse:
    """网关忽略 stream:true 返回 application/json 的替身。"""

    def __init__(self, body, content_type="application/json"):
        self._data = body.encode("utf-8") if isinstance(body, str) else body
        self.headers = {"Content-Type": content_type}

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return self._data

    def __iter__(self):
        return iter(())


class TestStreamPost(unittest.TestCase):
    """SSE 流式路径（第二十二轮 CF ~100s 非流式硬限病根的对症补丁）。"""

    def test_sse_assembly_content_tools_usage(self):
        import camty.llm.router as rt

        lines = [
            'data: {"choices":[{"delta":{"content":"He"}}]}',
            'data: {"choices":[{"delta":{"content":"llo"}}]}',
            'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":"f","arguments":"{\\"a\\""}}]}}]}',
            'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":":1}"}}]}}]}',
            'data: {"choices":[],"usage":{"prompt_tokens":5,"completion_tokens":7}}',
            "data: [DONE]",
            'data: {"choices":[{"delta":{"content":"已结束不应入账"}}]}',
        ]
        with mock.patch("urllib.request.urlopen", return_value=_FakeSSE(lines)) as m_urlopen:
            body = rt.LLMRouter._post_stream(
                "https://x.example/v1/chat/completions",
                {"Authorization": "Bearer k"}, {"model": "m", "messages": []}, timeout=30)
        sent = json.loads(m_urlopen.call_args[0][0].data.decode("utf-8"))
        self.assertIs(sent["stream"], True, "stream 标志在 payload 内上链")
        self.assertIn("text/event-stream", m_urlopen.call_args[0][0].headers.get("Accept", ""))
        msg = body["choices"][0]["message"]
        self.assertEqual(msg["content"], "Hello")
        tc = msg["tool_calls"][0]
        self.assertEqual((tc["id"], tc["function"]["name"]), ("c1", "f"))
        self.assertEqual(tc["function"]["arguments"], '{"a":1}')
        self.assertEqual(body["usage"]["completion_tokens"], 7)

    def test_sse_error_chunk_raises(self):
        import camty.llm.router as rt

        lines = ['data: {"error": {"message": "boom"}}', "data: [DONE]"]
        with mock.patch("urllib.request.urlopen", return_value=_FakeSSE(lines)):
            with self.assertRaises(rt.LLMError) as ctx:
                rt.LLMRouter._post_stream("https://x.example/v1/chat/completions",
                                          {}, {"model": "m", "messages": []}, timeout=30)
        self.assertIn("上游流式错误", str(ctx.exception))

    def test_sse_deadline_timeout(self):
        import camty.llm.router as rt

        slow = _FakeSSE(["data: [DONE]"], delay=0.05)
        with mock.patch("urllib.request.urlopen", return_value=slow):
            with self.assertRaises(rt.LLMError) as ctx:
                rt.LLMRouter._post_stream("https://x.example/v1/chat/completions",
                                          {}, {"model": "m", "messages": []}, timeout=0.01)
        self.assertIn("流式请求超时", str(ctx.exception))

    def test_chat_openai_stream_flag(self):
        import camty.llm.router as rt

        router = make_pool_router(("main",))
        captured = {}

        def fake_post(url, headers, payload, timeout=300.0, stream=False):
            captured["payload"], captured["stream"] = payload, stream
            return {"choices": [{"message": {"content": "ok"}}], "usage": {}}

        with mock.patch.object(rt.LLMRouter, "_post", side_effect=fake_post):
            router.chat("decide", [{"role": "user", "content": "a"}])
        self.assertTrue(captured["stream"], "LLM_STREAM 默认开 → _post 收 stream=True")
        self.assertNotIn("stream", captured["payload"], "stream 标志由 _post_stream 注入")

        with mock.patch.object(rt, "LLM_STREAM", False):
            with mock.patch.object(rt.LLMRouter, "_post", side_effect=fake_post):
                router.chat("decide", [{"role": "user", "content": "b"}])
        self.assertFalse(captured["stream"], "LLM_STREAM 关 → 非流式路径")
        self.assertIs(captured["payload"]["stream"], False)

    def test_post_stream_kwarg_routes(self):
        import camty.llm.router as rt

        calls = {}

        def fake_stream(url, headers, payload, timeout=300.0):
            calls["stream"] = payload
            return {"choices": [{"message": {"content": "s"}}], "usage": {}}

        with mock.patch.object(rt.LLMRouter, "_post_stream", staticmethod(fake_stream)):
            out = rt.LLMRouter._post("https://x.example/v1/chat/completions", {},
                                     {"model": "m"}, timeout=5, stream=True)
        self.assertEqual(out["choices"][0]["message"]["content"], "s")
        self.assertEqual(calls["stream"], {"model": "m"},
                         "_post 原样转发 payload（stream 标志由 _post_stream 注入）")

    def test_sse_truncated_stream_raises(self):
        import camty.llm.router as rt

        lines = ['data: {"choices":[{"delta":{"content":"半截"}}]}']
        with mock.patch("urllib.request.urlopen", return_value=_FakeSSE(lines)):
            with self.assertRaises(rt.LLMError) as ctx:
                rt.LLMRouter._post_stream("https://x.example/v1/chat/completions",
                                          {}, {"model": "m", "messages": []}, timeout=30)
        self.assertIn("流式响应不完整", str(ctx.exception))

    def test_sse_finish_reason_accepts_eof(self):
        import camty.llm.router as rt

        lines = [
            'data: {"choices":[{"delta":{"content":"完整"},"finish_reason":null}]}',
            'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}',
        ]
        with mock.patch("urllib.request.urlopen", return_value=_FakeSSE(lines)):
            body = rt.LLMRouter._post_stream("https://x.example/v1/chat/completions",
                                             {}, {"model": "m", "messages": []}, timeout=30)
        self.assertEqual(body["choices"][0]["message"]["content"], "完整")

    def test_sse_midstream_network_errors_become_llm_error(self):
        import http.client
        import ssl

        import camty.llm.router as rt

        cases = [
            (ConnectionResetError("reset"), "网络错误"),
            (OSError("broken pipe"), "网络错误"),
            (ssl.SSLError("ssl eof"), "网络错误"),
            (http.client.IncompleteRead(b"par"), "流式响应中断"),
            (http.client.RemoteDisconnected("remote closed"), "流式响应中断"),
        ]
        for exc, expected in cases:
            with self.subTest(exc=type(exc).__name__):
                lines = ['data: {"choices":[{"delta":{"content":"半截"}}]}']
                with mock.patch("urllib.request.urlopen",
                                return_value=_FakeSSE(lines, error=exc)):
                    with self.assertRaises(rt.LLMError) as ctx:
                        rt.LLMRouter._post_stream(
                            "https://x.example/v1/chat/completions",
                            {}, {"model": "m", "messages": []}, timeout=30)
                self.assertIn(expected, str(ctx.exception))

    def test_sse_open_errors_mapping(self):
        import urllib.error

        import camty.llm.router as rt

        def http_error(*args, **kwargs):
            raise urllib.error.HTTPError(
                "https://x.example/v1", 429, "Too Many Requests", {},
                __import__("io").BytesIO(b"rate limited"))

        with mock.patch("urllib.request.urlopen", side_effect=http_error):
            with self.assertRaises(rt.LLMError) as ctx:
                rt.LLMRouter._post_stream("https://x.example/v1/chat/completions",
                                          {}, {"model": "m", "messages": []}, timeout=30)
        self.assertIn("HTTP 429", str(ctx.exception))
        self.assertIn("rate limited", str(ctx.exception))

        with mock.patch("urllib.request.urlopen",
                        side_effect=urllib.error.URLError("dns fail")):
            with self.assertRaises(rt.LLMError) as ctx:
                rt.LLMRouter._post_stream("https://x.example/v1/chat/completions",
                                          {}, {"model": "m", "messages": []}, timeout=30)
        self.assertIn("网络错误", str(ctx.exception))

        with mock.patch("urllib.request.urlopen", side_effect=TimeoutError("timed out")):
            with self.assertRaises(rt.LLMError) as ctx:
                rt.LLMRouter._post_stream("https://x.example/v1/chat/completions",
                                          {}, {"model": "m", "messages": []}, timeout=30)
        self.assertIn("流式请求超时", str(ctx.exception))

    def test_chat_switches_candidate_on_midstream_reset(self):
        import camty.llm.router as rt

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(rt, "DEFAULT_LLM_MIN_INTERVAL", 0.0):
                router = rt.LLMRouter(vault_path=Path(tmp) / "none.json")
            for name in ("main", "backup"):
                router.providers[name] = rt.ProviderConfig(
                    name, "openai", f"https://{name}.example/v1", f"sk-{name}",
                    {"decide": name})
            calls = []

            def fake_urlopen(req, timeout=None):
                calls.append(req.full_url)
                if "main.example" in req.full_url:
                    return _FakeSSE(
                        ['data: {"choices":[{"delta":{"content":"半截"}}]}'],
                        error=ConnectionResetError("reset by peer"))
                return _FakeSSE([
                    'data: {"choices":[{"delta":{"content":"完整"}}]}',
                    "data: [DONE]",
                ])

            with mock.patch.object(rt, "LLM_STREAM", True), \
                 mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
                out = router.chat("decide", [{"role": "user", "content": "go"}])
            records = router.usage.read()
        self.assertEqual(out["content"], "完整")
        self.assertEqual(len(calls), 2)
        self.assertEqual([r["provider"] for r in records], ["main", "backup"])
        self.assertFalse(records[0]["ok"])
        self.assertIn("网络错误", records[0]["error"])
        self.assertTrue(records[1]["ok"])
        self.assertEqual(router._breaker["main"]["fails"], 1,
                         "流中重置应计入熔断瞬态失败")

    def test_sse_error_null_is_not_error(self):
        import camty.llm.router as rt

        lines = [
            'data: {"choices":[{"delta":{"content":"hi"}}],"error":null}',
            "data: [DONE]",
        ]
        with mock.patch("urllib.request.urlopen", return_value=_FakeSSE(lines)):
            body = rt.LLMRouter._post_stream("https://x.example/v1/chat/completions",
                                             {}, {"model": "m", "messages": []}, timeout=30)
        self.assertEqual(body["choices"][0]["message"]["content"], "hi")

    def test_sse_finish_reason_ignores_later_content_keeps_usage(self):
        import camty.llm.router as rt

        lines = [
            'data: {"choices":[{"delta":{"content":"A"},"finish_reason":null}]}',
            'data: {"choices":[{"index":0,"delta":{"content":"B"},"finish_reason":"stop"}]}',
            'data: {"choices":[{"index":0,"delta":{"content":"C"}}]}',
            'data: {"choices":[],"usage":{"prompt_tokens":3,"completion_tokens":4}}',
            "data: [DONE]",
        ]
        with mock.patch("urllib.request.urlopen", return_value=_FakeSSE(lines)):
            body = rt.LLMRouter._post_stream("https://x.example/v1/chat/completions",
                                             {}, {"model": "m", "messages": []}, timeout=30)
        msg = body["choices"][0]["message"]
        self.assertEqual(msg["content"], "AB", "finish_reason 后的正文不再入账")
        self.assertEqual(body["usage"], {"prompt_tokens": 3, "completion_tokens": 4})

    def test_sse_multi_choice_finish_reason(self):
        import camty.llm.router as rt

        lines = [
            'data: {"choices":[{"index":0,"delta":{"content":"主"},"finish_reason":null},'
            '{"index":1,"delta":{"content":"副"},"finish_reason":"stop"}]}',
            'data: {"choices":[{"index":0,"delta":{"content":"后续"},"finish_reason":null}]}',
        ]
        with mock.patch("urllib.request.urlopen", return_value=_FakeSSE(lines)):
            body = rt.LLMRouter._post_stream("https://x.example/v1/chat/completions",
                                             {}, {"model": "m", "messages": []}, timeout=30)
        self.assertEqual(body["choices"][0]["message"]["content"], "主",
                         "任一 choice 的 finish_reason 都应判定终态，且只取主 choice 正文")

    def test_sse_malformed_frames_are_safe(self):
        import camty.llm.router as rt

        lines = [
            "data: []",
            'data: "ping"',
            'data: {"choices":"oops"}',
            'data: {"choices":[null]}',
            'data: {"choices":[{"delta":{"content":["bad"]}}]}',
            'data: {"choices":[{"delta":{"content":"ok","tool_calls":"oops"}}]}',
            'data: {"choices":[{"delta":{"tool_calls":[{"index":null,"id":"c1",'
            '"function":{"name":"f","arguments":"{}"}},{"index":"x","id":"c2",'
            '"function":{"name":"g","arguments":"{}"}}]}}]}',
            "data: [DONE]",
        ]
        with mock.patch("urllib.request.urlopen", return_value=_FakeSSE(lines)):
            body = rt.LLMRouter._post_stream("https://x.example/v1/chat/completions",
                                             {}, {"model": "m", "messages": []}, timeout=30)
        msg = body["choices"][0]["message"]
        self.assertEqual(msg["content"], "ok")
        self.assertEqual([tc["id"] for tc in msg["tool_calls"]], ["c1", "c2"])

    def test_sse_non_stream_json_falls_back(self):
        import camty.llm.router as rt

        body = {"choices": [{"message": {"content": "非流式回退"}}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 2}}
        with mock.patch("urllib.request.urlopen",
                        return_value=_FakeJSONResponse(json.dumps(body))):
            out = rt.LLMRouter._post_stream("https://x.example/v1/chat/completions",
                                            {}, {"model": "m", "messages": []}, timeout=30)
        self.assertEqual(out["choices"][0]["message"]["content"], "非流式回退")

        raw = mock.MagicMock()
        raw.__enter__.return_value = raw
        raw.__exit__.return_value = False
        raw.headers = {}
        raw.__iter__.return_value = iter([json.dumps(body).encode("utf-8")])
        raw.read.return_value = b""
        with mock.patch("urllib.request.urlopen", return_value=raw):
            out2 = rt.LLMRouter._post_stream("https://x.example/v1/chat/completions",
                                             {}, {"model": "m", "messages": []}, timeout=30)
        self.assertEqual(out2["choices"][0]["message"]["content"], "非流式回退")

    def test_sse_multiline_data_comments_empty_frames(self):
        import camty.llm.router as rt

        lines = [
            ": keep-alive",
            "",
            "event: message",
            'data: {"choices":[{"delta":',
            'data: {"content":"多行"}}]}',
            "",
            'data: {"choices":[{"delta":{"content":"帧"}}]}',
            "",
            "data: [DONE]",
        ]
        with mock.patch("urllib.request.urlopen", return_value=_FakeSSE(lines)):
            body = rt.LLMRouter._post_stream("https://x.example/v1/chat/completions",
                                             {}, {"model": "m", "messages": []}, timeout=30)
        self.assertEqual(body["choices"][0]["message"]["content"], "多行帧")


class TestToolArgumentParsing(unittest.TestCase):
    """A1：工具参数 JSON 安全解析（畸形/截断/非 dict 不抛异常）。"""

    def test_helper_variants(self):
        import camty.llm.router as rt

        self.assertEqual(rt._parse_tool_arguments(None), {})
        self.assertEqual(rt._parse_tool_arguments(""), {})
        self.assertEqual(rt._parse_tool_arguments("{}"), {})
        self.assertEqual(rt._parse_tool_arguments({"a": 1}), {"a": 1})
        self.assertEqual(rt._parse_tool_arguments('{"a": 1}'), {"a": 1})
        self.assertEqual(rt._parse_tool_arguments('{"a": '), {})
        self.assertEqual(rt._parse_tool_arguments("[1, 2]"), {})
        self.assertEqual(rt._parse_tool_arguments("42"), {})
        self.assertEqual(rt._parse_tool_arguments('"text"'), {})
        # BOM 前缀、bytes/bytearray、非字符串/布尔值边界
        self.assertEqual(rt._parse_tool_arguments('\ufeff{"a": 1}'), {"a": 1})
        self.assertEqual(rt._parse_tool_arguments(b'{"a": 2}'), {"a": 2})
        self.assertEqual(rt._parse_tool_arguments(bytearray(b'{"a": 3}')), {"a": 3})
        self.assertEqual(rt._parse_tool_arguments(b"\xff\xfe"), {})
        self.assertEqual(rt._parse_tool_arguments(True), {})
        self.assertEqual(rt._parse_tool_arguments(0), {})
        self.assertEqual(rt._parse_tool_arguments([1, 2]), {})

    def test_openai_malformed_arguments_degrade(self):
        import camty.llm.router as rt

        router = make_pool_router(("main",))
        body = {"choices": [{"message": {
            "content": "",
            "tool_calls": [
                {"id": "c1", "function": {"name": "f", "arguments": '{"a": '}},
                {"id": "c2", "function": {"name": "g", "arguments": "[1,2]"}},
                {"id": "c3", "function": {"name": "h", "arguments": '{"ok": 1}'}},
            ],
        }}], "usage": {}}
        with mock.patch.object(rt.LLMRouter, "_post", return_value=body):
            out = router.chat("decide", [{"role": "user", "content": "go"}])
        calls = {tc["id"]: tc for tc in out["tool_calls"]}
        self.assertEqual(calls["c1"]["arguments"], {})
        self.assertEqual(calls["c2"]["arguments"], {})
        self.assertEqual(calls["c3"]["arguments"], {"ok": 1})

    def test_responses_malformed_arguments_degrade(self):
        import camty.llm.router as rt

        body = {"output": [
            {"type": "function_call", "call_id": "fc_1", "name": "f", "arguments": "{truncated"},
            {"type": "function_call", "call_id": "fc_2", "name": "g", "arguments": '["x"]'},
            {"type": "function_call", "call_id": "fc_3", "name": "h", "arguments": '{"ok": true}'},
        ]}
        out = rt.LLMRouter._parse_responses_output(body)
        calls = {tc["id"]: tc for tc in out["tool_calls"]}
        self.assertEqual(calls["fc_1"]["arguments"], {})
        self.assertEqual(calls["fc_2"]["arguments"], {})
        self.assertEqual(calls["fc_3"]["arguments"], {"ok": True})


class TestProtocolStreaming(unittest.TestCase):
    """A3：anthropic / responses 协议 SSE 流式覆盖（mock urlopen + 假 SSE 行）。"""

    def _router_for(self, kind: str):
        import camty.llm.router as rt

        router = rt.LLMRouter.__new__(rt.LLMRouter)
        router.providers = {
            "p": rt.ProviderConfig("p", kind, "https://api.example/v1",
                                   "sk-ant" if kind == "anthropic" else "sk-x", {"decide": "m"}),
        }
        router.usage = mock.MagicMock()
        return router

    def test_anthropic_stream_assembly(self):
        import camty.llm.router as rt

        lines = [
            'data: {"type":"message_start","message":{"usage":{"input_tokens":12,"output_tokens":1}}}',
            'data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}',
            'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hi "}}',
            'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"there"}}',
            'data: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_1","name":"nuclei"}}',
            'data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\\"hosts\\":"}}',
            'data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"[\\"https://a.com\\"]}"}}',
            'data: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":9}}',
            'data: {"type":"message_stop"}',
        ]
        router = self._router_for("anthropic")
        with mock.patch.object(rt, "LLM_STREAM", True), \
             mock.patch("urllib.request.urlopen", return_value=_FakeSSE(lines)) as m_urlopen:
            out = router.chat("decide", [{"role": "user", "content": "go"}],
                              tools=[{"type": "function", "function": {"name": "nuclei", "parameters": {}}}])
        sent = json.loads(m_urlopen.call_args[0][0].data.decode("utf-8"))
        self.assertIs(sent["stream"], True)
        self.assertIn("x-api-key", {k.lower() for k in m_urlopen.call_args[0][0].headers})
        self.assertEqual(out["content"], "Hi there")
        self.assertEqual(out["tool_calls"], [
            {"id": "toolu_1", "name": "nuclei", "arguments": {"hosts": ["https://a.com"]}}
        ])
        self.assertEqual(out["usage"], {"prompt_tokens": 12, "completion_tokens": 9})

    def test_anthropic_stream_truncated_raises(self):
        import camty.llm.router as rt

        lines = [
            'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"半截"}}',
        ]
        router = self._router_for("anthropic")
        with mock.patch.object(rt, "LLM_STREAM", True), \
             mock.patch("urllib.request.urlopen", return_value=_FakeSSE(lines)):
            with self.assertRaises(rt.LLMError) as ctx:
                router.chat("decide", [{"role": "user", "content": "go"}])
        self.assertIn("流式响应不完整", str(ctx.exception))

    def test_anthropic_non_stream_when_disabled(self):
        import camty.llm.router as rt

        body = {"content": [{"type": "text", "text": "ok"}],
                "usage": {"input_tokens": 1, "output_tokens": 2}}
        router = self._router_for("anthropic")
        with mock.patch.object(rt, "LLM_STREAM", False), \
             mock.patch.object(rt.LLMRouter, "_post", return_value=body) as m_post:
            out = router.chat("decide", [{"role": "user", "content": "go"}])
        m_post.assert_called_once()
        self.assertEqual(out["content"], "ok")
        self.assertEqual(out["usage"], {"prompt_tokens": 1, "completion_tokens": 2})

    def test_responses_stream_assembly(self):
        import camty.llm.router as rt

        lines = [
            'data: {"type":"response.created","response":{}}',
            'data: {"type":"response.output_text.delta","delta":"Hello "}',
            'data: {"type":"response.output_text.delta","delta":"world"}',
            'data: {"type":"response.output_item.added","output_index":1,"item":{"type":"function_call","id":"fc_1","call_id":"call_1","name":"subfinder"}}',
            'data: {"type":"response.function_call_arguments.delta","output_index":1,"item_id":"fc_1","delta":"{\\"domain\\":"}',
            'data: {"type":"response.function_call_arguments.delta","output_index":1,"item_id":"fc_1","delta":"\\"x.com\\"}"}',
            # done 不带 arguments：结果必须由上面的 delta 拼接得到
            'data: {"type":"response.output_item.done","output_index":1,"item":{"type":"function_call","id":"fc_1","call_id":"call_1","name":"subfinder"}}',
            'data: {"type":"response.completed","response":{"usage":{"input_tokens":20,"output_tokens":5}}}',
        ]
        router = self._router_for("responses")
        with mock.patch.object(rt, "LLM_STREAM", True), \
             mock.patch("urllib.request.urlopen", return_value=_FakeSSE(lines)) as m_urlopen:
            out = router.chat("decide", [{"role": "user", "content": "go"}],
                              tools=[{"type": "function", "function": {"name": "subfinder", "parameters": {}}}])
        sent = json.loads(m_urlopen.call_args[0][0].data.decode("utf-8"))
        self.assertIs(sent["stream"], True)
        self.assertIn("Authorization", m_urlopen.call_args[0][0].headers)
        self.assertEqual(out["content"], "Hello world")
        self.assertEqual(out["tool_calls"], [
            {"id": "call_1", "name": "subfinder", "arguments": {"domain": "x.com"}}
        ])
        self.assertEqual(out["usage"], {"prompt_tokens": 20, "completion_tokens": 5})

    def test_responses_stream_truncated_raises(self):
        import camty.llm.router as rt

        lines = ['data: {"type":"response.output_text.delta","delta":"半截"}']
        router = self._router_for("responses")
        with mock.patch.object(rt, "LLM_STREAM", True), \
             mock.patch("urllib.request.urlopen", return_value=_FakeSSE(lines)):
            with self.assertRaises(rt.LLMError) as ctx:
                router.chat("decide", [{"role": "user", "content": "go"}])
        self.assertIn("流式响应不完整", str(ctx.exception))

    def test_responses_non_stream_when_disabled(self):
        import camty.llm.router as rt

        body = {"output": [{"type": "message", "content": [{"type": "output_text", "text": "ok"}]}],
                "usage": {"input_tokens": 3, "output_tokens": 4}}
        router = self._router_for("responses")
        with mock.patch.object(rt, "LLM_STREAM", False), \
             mock.patch.object(rt.LLMRouter, "_post", return_value=body) as m_post:
            out = router.chat("decide", [{"role": "user", "content": "go"}])
        m_post.assert_called_once()
        self.assertEqual(out["content"], "ok")
        self.assertEqual(out["usage"], {"prompt_tokens": 3, "completion_tokens": 4})

    def _run_streaming(self, kind, lines, tools=None):
        import camty.llm.router as rt

        router = self._router_for(kind)
        with mock.patch.object(rt, "LLM_STREAM", True), \
             mock.patch("urllib.request.urlopen", return_value=_FakeSSE(lines)):
            return router.chat("decide", [{"role": "user", "content": "go"}], tools=tools)

    def test_responses_delta_before_added_no_output_index(self):
        lines = [
            'data: {"type":"response.function_call_arguments.delta","item_id":"fc_1","delta":"{\\"a\\":"}',
            'data: {"type":"response.function_call_arguments.delta","item_id":"fc_1","delta":"1}"}',
            'data: {"type":"response.output_item.added","item":{"type":"function_call","id":"fc_1","call_id":"call_1","name":"f"}}',
            'data: {"type":"response.completed","response":{}}',
        ]
        out = self._run_streaming("responses", lines)
        self.assertEqual(out["tool_calls"], [
            {"id": "call_1", "name": "f", "arguments": {"a": 1}}
        ])

    def test_responses_same_output_index_different_item_id(self):
        lines = [
            'data: {"type":"response.output_item.added","output_index":0,"item":{"type":"function_call","id":"fc_1","call_id":"call_1","name":"f"}}',
            'data: {"type":"response.function_call_arguments.delta","output_index":0,"item_id":"fc_1","delta":"{\\"a\\":1}"}',
            'data: {"type":"response.output_item.added","output_index":0,"item":{"type":"function_call","id":"fc_2","call_id":"call_2","name":"g"}}',
            'data: {"type":"response.function_call_arguments.delta","output_index":0,"item_id":"fc_2","delta":"{\\"b\\":2}"}',
            'data: {"type":"response.completed","response":{}}',
        ]
        out = self._run_streaming("responses", lines)
        self.assertEqual(out["tool_calls"], [
            {"id": "call_1", "name": "f", "arguments": {"a": 1}},
            {"id": "call_2", "name": "g", "arguments": {"b": 2}},
        ])

    def test_responses_text_delta_with_completed_call(self):
        lines = [
            'data: {"type":"response.output_text.delta","delta":"文本"}',
            'data: {"type":"response.completed","response":{"output":['
            '{"type":"message","content":[{"type":"output_text","text":"文本"}]},'
            '{"type":"function_call","call_id":"call_9","name":"f","arguments":"{\\"x\\":2}"}'
            '],"usage":{"input_tokens":1,"output_tokens":2}}}',
        ]
        out = self._run_streaming("responses", lines)
        self.assertEqual(out["content"], "文本")
        self.assertEqual(out["tool_calls"], [
            {"id": "call_9", "name": "f", "arguments": {"x": 2}}
        ])

    def test_responses_added_empty_slot_with_completed(self):
        lines = [
            'data: {"type":"response.output_item.added","output_index":0,"item":{"type":"function_call","id":"fc_1","name":"f"}}',
            'data: {"type":"response.completed","response":{"output":['
            '{"type":"function_call","id":"fc_1","call_id":"call_1","name":"f","arguments":"{\\"ok\\":true}"}'
            ']}}',
        ]
        out = self._run_streaming("responses", lines)
        self.assertEqual(out["tool_calls"], [
            {"id": "call_1", "name": "f", "arguments": {"ok": True}}
        ])

    def test_responses_completed_only(self):
        lines = [
            'data: {"type":"response.completed","response":{"output":['
            '{"type":"message","content":[{"type":"output_text","text":"仅完成"}]},'
            '{"type":"function_call","call_id":"call_1","name":"f","arguments":"{\\"a\\":1}"}'
            ']}}',
        ]
        out = self._run_streaming("responses", lines)
        self.assertEqual(out["content"], "仅完成")
        self.assertEqual(out["tool_calls"], [
            {"id": "call_1", "name": "f", "arguments": {"a": 1}}
        ])

    def test_responses_done_without_completed(self):
        lines = [
            'data: {"type":"response.output_text.delta","delta":"已输出"}',
            "data: [DONE]",
        ]
        out = self._run_streaming("responses", lines)
        self.assertEqual(out["content"], "已输出")
        self.assertEqual(out["tool_calls"], [])

    def test_responses_incomplete_raises(self):
        import camty.llm.router as rt

        lines = [
            'data: {"type":"response.output_text.delta","delta":"半截"}',
            'data: {"type":"response.incomplete","response":{"incomplete_details":{"reason":"max_output_tokens"}}}',
        ]
        with self.assertRaises(rt.LLMError) as ctx:
            self._run_streaming("responses", lines)
        self.assertIn("response.incomplete", str(ctx.exception))

    def test_responses_malformed_frames_are_safe(self):
        lines = [
            "data: []",
            'data: "bad"',
            'data: {"type":"response.output_text.delta","delta":["bad"]}',
            'data: {"type":"response.output_item.added","item":"bad"}',
            'data: {"type":"response.function_call_arguments.delta","item_id":"fc_1","delta":"{\\"a\\":1}"}',
            'data: {"type":"response.completed","response":{"output":"not-list"}}',
        ]
        out = self._run_streaming("responses", lines)
        self.assertEqual(out["content"], "")
        self.assertEqual(out["tool_calls"], [], "id/name 均为空的槽不输出")

    def test_responses_malformed_arguments_stream_degrade(self):
        lines = [
            'data: {"type":"response.output_item.added","output_index":0,"item":{"type":"function_call","id":"fc_1","call_id":"call_1","name":"f"}}',
            'data: {"type":"response.function_call_arguments.delta","item_id":"fc_1","delta":"{trunc"}',
            'data: {"type":"response.completed","response":{}}',
        ]
        out = self._run_streaming("responses", lines)
        self.assertEqual(out["tool_calls"], [
            {"id": "call_1", "name": "f", "arguments": {}}
        ])

    def test_responses_non_stream_json_fallback(self):
        import camty.llm.router as rt

        body = {"output": [{"type": "function_call", "call_id": "fc_1", "name": "f",
                            "arguments": '{"a": 1}'}],
                "usage": {"input_tokens": 5, "output_tokens": 6}}
        router = self._router_for("responses")
        with mock.patch.object(rt, "LLM_STREAM", True), \
             mock.patch("urllib.request.urlopen",
                        return_value=_FakeJSONResponse(json.dumps(body))):
            out = router.chat("decide", [{"role": "user", "content": "go"}])
        self.assertEqual(out["tool_calls"], [
            {"id": "fc_1", "name": "f", "arguments": {"a": 1}}
        ])
        self.assertEqual(out["usage"], {"prompt_tokens": 5, "completion_tokens": 6})

    def test_anthropic_start_input_and_delta_before_start(self):
        import camty.llm.router as rt

        lines = [
            # 第 0 块：delta 先于 start（非标准），start 到达只补元数据
            'data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\\"a\\":1}"}}',
            'data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_0","name":"f"}}',
            # 第 1 块：start 自带完整 input，无 delta
            'data: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_1","name":"g","input":{"b":2}}}',
            # 第 2 块：start 空 input + delta 拼接
            'data: {"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"toolu_2","name":"h","input":{}}}',
            'data: {"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\\"c\\":3}"}}',
            'data: {"type":"message_stop"}',
        ]
        out = self._run_streaming("anthropic", lines)
        self.assertEqual(out["tool_calls"], [
            {"id": "toolu_0", "name": "f", "arguments": {"a": 1}},
            {"id": "toolu_1", "name": "g", "arguments": {"b": 2}},
            {"id": "toolu_2", "name": "h", "arguments": {"c": 3}},
        ])

    def test_anthropic_orphan_delta_slot_filtered(self):
        lines = [
            'data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\\"x\\":1}"}}',
            'data: {"type":"message_stop"}',
        ]
        out = self._run_streaming("anthropic", lines)
        self.assertEqual(out["tool_calls"], [], "id/name 均为空的槽应被过滤")

    def test_anthropic_malformed_frames_are_safe(self):
        lines = [
            "data: []",
            'data: "bad"',
            'data: {"type":"content_block_delta","index":"bad","delta":"oops"}',
            'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":["bad"]}}',
            'data: {"type":"content_block_start","index":1,"content_block":"bad"}',
            'data: {"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{trunc"}}',
            'data: {"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"toolu_x","name":"f"}}',
            'data: {"type":"message_stop"}',
        ]
        out = self._run_streaming("anthropic", lines)
        self.assertEqual(out["content"], "")
        self.assertEqual(out["tool_calls"], [
            {"id": "toolu_x", "name": "f", "arguments": {}}
        ])

    def test_anthropic_non_stream_string_input_uses_helper(self):
        import camty.llm.router as rt

        body = {"content": [{"type": "tool_use", "id": "tu_1", "name": "f",
                             "input": '{"a": 1}'}],
                "usage": {"input_tokens": 1, "output_tokens": 2}}
        router = self._router_for("anthropic")
        with mock.patch.object(rt, "LLM_STREAM", False), \
             mock.patch.object(rt.LLMRouter, "_post", return_value=body):
            out = router.chat("decide", [{"role": "user", "content": "go"}])
        self.assertEqual(out["tool_calls"], [
            {"id": "tu_1", "name": "f", "arguments": {"a": 1}}
        ])

    def test_anthropic_non_stream_json_fallback(self):
        import camty.llm.router as rt

        body = {"content": [{"type": "text", "text": "回退"}],
                "usage": {"input_tokens": 7, "output_tokens": 8}}
        router = self._router_for("anthropic")
        with mock.patch.object(rt, "LLM_STREAM", True), \
             mock.patch("urllib.request.urlopen",
                        return_value=_FakeJSONResponse(json.dumps(body))):
            out = router.chat("decide", [{"role": "user", "content": "go"}])
        self.assertEqual(out["content"], "回退")
        self.assertEqual(out["usage"], {"prompt_tokens": 7, "completion_tokens": 8})

    def test_openai_stream_malformed_arguments_degrade(self):
        import camty.llm.router as rt

        router = make_pool_router(("main",))
        lines = [
            'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c1",'
            '"function":{"name":"f","arguments":"{trunc"}}]}}]}',
            "data: [DONE]",
        ]
        with mock.patch.object(rt, "LLM_STREAM", True), \
             mock.patch.object(rt, "DEFAULT_LLM_MIN_INTERVAL", 0.0), \
             mock.patch("urllib.request.urlopen", return_value=_FakeSSE(lines)):
            out = router.chat("decide", [{"role": "user", "content": "go"}])
        self.assertEqual(out["tool_calls"], [
            {"id": "c1", "name": "f", "arguments": {}}
        ])


class TestGoogleGeminiProtocol(unittest.TestCase):
    """google 协议：消息/工具转换、请求构造、响应解析、流式拼装。"""

    def _router(self):
        from camty.llm.router import LLMRouter
        return LLMRouter.__new__(LLMRouter)

    def test_kind_registered(self):
        from camty.llm.router import KINDS
        self.assertIn("google", KINDS)

    def test_contents_conversion_with_tool_roundtrip(self):
        r = self._router()
        system, contents = r._to_google_contents([
            {"role": "system", "content": "sys prompt"},
            {"role": "user", "content": "hi"},
            {"role": "assistant", "content": "calling", "tool_calls": [
                {"id": "t1", "name": "subfinder", "arguments": {"domain": "a.com"}}]},
            {"role": "tool", "tool_call_id": "t1", "content": "3 hosts"},
        ])
        self.assertEqual(system, "sys prompt")
        self.assertEqual(contents[0], {"role": "user", "parts": [{"text": "hi"}]})
        self.assertEqual(contents[1]["role"], "model")
        self.assertEqual(contents[1]["parts"][0], {"text": "calling"})
        self.assertEqual(contents[1]["parts"][1],
                         {"functionCall": {"name": "subfinder", "args": {"domain": "a.com"}}})
        self.assertEqual(contents[2]["role"], "user")
        fr = contents[2]["parts"][0]["functionResponse"]
        self.assertEqual(fr["name"], "subfinder")
        self.assertIn("3 hosts", fr["response"]["content"])

    def test_chat_google_builds_request_and_parses_response(self):
        from unittest import mock
        from camty.llm.router import ProviderConfig

        r = self._router()
        captured = {}

        def fake_post(url, headers, payload, timeout=300.0, stream=False):
            captured.update(url=url, headers=headers, payload=payload)
            return {
                "candidates": [{"content": {"parts": [
                    {"text": "hello "}, {"text": "world"},
                    {"functionCall": {"name": "httpx", "args": {"url": "https://a.com"}}},
                ]}, "finishReason": "STOP"}],
                "usageMetadata": {"promptTokenCount": 11, "candidatesTokenCount": 7},
            }

        cfg = ProviderConfig("g", "google", "https://generativelanguage.googleapis.com/v1beta", "k")
        tools = [{"type": "function", "function": {
            "name": "httpx", "description": "d",
            "parameters": {"type": "object", "additionalProperties": False,
                           "properties": {"url": {"type": "string"}}, "required": ["url"]}}}]
        with mock.patch.object(r, "_post", side_effect=fake_post), \
                mock.patch("camty.llm.router.LLM_STREAM", False):
            out = r._chat_google(cfg, "gemini-2.5-pro", [{"role": "user", "content": "ping"}], tools)
        self.assertEqual(
            captured["url"],
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:generateContent")
        self.assertEqual(captured["headers"].get("x-goog-api-key"), "k")
        self.assertNotIn("additionalProperties", str(captured["payload"]["tools"]))
        self.assertEqual(captured["payload"]["tools"][0]["functionDeclarations"][0]["name"], "httpx")
        self.assertEqual(out["content"], "hello world")
        self.assertEqual(out["tool_calls"][0]["name"], "httpx")
        self.assertEqual(out["tool_calls"][0]["arguments"], {"url": "https://a.com"})
        self.assertEqual(out["usage"], {"prompt_tokens": 11, "completion_tokens": 7})

    def test_google_stream_assembly_and_error(self):
        from unittest import mock
        from camty.llm.router import LLMError

        r = self._router()
        events = [
            '{"candidates":[{"content":{"parts":[{"text":"he"}]}}]}',
            '{"candidates":[{"content":{"parts":[{"text":"llo"}]}}]}',
            '{"candidates":[{"content":{"parts":[{"functionCall":{"name":"f","args":{"x":1}}}]},'
            '"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":5,"candidatesTokenCount":2}}',
        ]
        with mock.patch.object(type(r), "_iter_sse", staticmethod(lambda *a, **k: iter(events))):
            out = r._assemble_google_stream("u", {}, {})
        self.assertEqual(out["content"], "hello")
        self.assertEqual(out["tool_calls"][0]["name"], "f")
        self.assertEqual(out["tool_calls"][0]["arguments"], {"x": 1})
        self.assertEqual(out["usage"], {"prompt_tokens": 5, "completion_tokens": 2})
        with self.assertRaises(LLMError):
            r._parse_google_response({"error": {"message": "bad key"}})


if __name__ == "__main__":
    unittest.main()
