"""race-fire 适配器测试：last-byte 并发到达、参数校验、scope 门控、注册。"""

from __future__ import annotations

import http.server
import socketserver
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from camty.adapters.base import RunContext
from camty.adapters.race_fire import RaceFireAdapter
from camty.adapters.registry import REGISTRY
from camty.guardrail.audit import Audit
from camty.guardrail.scope import Scope, ScopeError


def make_ctx(tmp: str, domains=("127.0.0.1",)) -> RunContext:
    scope = Scope({"domains": list(domains), "min_interval_seconds": 0})
    audit = Audit(Path(tmp) / "audit.jsonl")
    eng = mock.MagicMock()
    eng.dir = Path(tmp)
    eng.context = {"proxy": ""}
    return RunContext(scope, audit, Path(tmp) / "evidence",
                      ledger=mock.MagicMock(), eng=eng)


class _RaceHandler(http.server.BaseHTTPRequestHandler):
    hits: list = []
    lock = threading.Lock()

    def do_GET(self):
        with self.lock:
            self.hits.append(time.time())
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class TestRaceFireAdapter(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.ctx = make_ctx(self.tmp)
        self.adapter = RaceFireAdapter()
        _RaceHandler.hits = []
        self.srv = _Server(("127.0.0.1", 0), _RaceHandler)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def test_registered(self):
        self.assertIsInstance(REGISTRY["race-fire"], RaceFireAdapter)
        self.assertFalse(self.adapter.requires_confirm)
        self.assertFalse(self.adapter.requires_finding)
        self.assertTrue(self.adapter.available())

    def test_last_byte_fires_concurrently(self):
        r = self.adapter.run(
            {"url": f"http://127.0.0.1:{self.port}/x", "count": 8,
             "mode": "last-byte", "timeout": 5}, self.ctx)
        self.assertTrue(r.data["ok"])
        self.assertEqual(r.data["count"], 8)
        self.assertEqual(r.data["status_counts"].get("200"), 8)
        self.assertEqual(len(_RaceHandler.hits), 8)
        spread_ms = (max(_RaceHandler.hits) - min(_RaceHandler.hits)) * 1000
        self.assertLess(spread_ms, 250, f"并发到达跨度应很小，实际 {spread_ms:.1f}ms")
        self.assertTrue(Path(r.evidence).is_file())

    def test_items_list_supported(self):
        url = f"http://127.0.0.1:{self.port}/x"
        r = self.adapter.run({"items": [{"url": url}, {"url": url}],
                              "mode": "last-byte", "timeout": 5}, self.ctx)
        self.assertEqual(r.data["count"], 2)
        self.assertEqual(len(_RaceHandler.hits), 2)

    def test_scope_rejects_out_of_scope(self):
        with self.assertRaises(ScopeError):
            self.adapter.run({"url": "https://evil.example.com/x", "count": 2,
                              "mode": "last-byte", "timeout": 2}, self.ctx)

    def test_bad_args_fail_closed(self):
        r = self.adapter.run({"url": f"http://127.0.0.1:{self.port}/x",
                              "count": 999, "mode": "last-byte"}, self.ctx)
        self.assertFalse(r.data["ok"])
        self.assertIn("count", r.data["error"])
        r2 = self.adapter.run({"mode": "bogus", "url": f"http://127.0.0.1:{self.port}/x"}, self.ctx)
        self.assertFalse(r2.data["ok"])
        self.assertIn("mode", r2.data["error"])
        r3 = self.adapter.run({"mode": "last-byte"}, self.ctx)
        self.assertFalse(r3.data["ok"])

    def test_schema(self):
        schema = self.adapter.tool_schema()
        props = schema["properties"]
        for key in ("url", "items", "count", "mode", "delay_ms", "timeout"):
            self.assertIn(key, props)
        self.assertEqual(props["mode"]["enum"], ["last-byte", "http2"])


if __name__ == "__main__":
    unittest.main()
