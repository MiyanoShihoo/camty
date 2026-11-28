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
            with mock.patch("camty.modules.http_fp.fetch",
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


if __name__ == "__main__":
    unittest.main()
