"""collaborator 适配器测试：本地假桥接服务器（无 Burp 依赖）。"""

from __future__ import annotations

import http.server
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from camty.adapters.base import RunContext
from camty.adapters.collaborator import CollaboratorAdapter
from camty.guardrail.audit import Audit
from camty.guardrail.scope import Scope


class _BridgeHandler(http.server.BaseHTTPRequestHandler):
    interactions: list[dict] = []

    def do_GET(self):
        if self.path == "/new":
            payload = {
                "payload": "abc123.oastify.com",
                "id": "abc123",
                "server": "oastify.com",
                "secret_key": "k",
            }
        elif self.path == "/interactions":
            payload = {"interactions": self.interactions}
        else:
            self.send_response(404)
            self.end_headers()
            return
        data = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class TestCollaboratorAdapter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _BridgeHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls._env = mock.patch.dict(os.environ, {
            "CAMTY_COLLAB_BRIDGE": f"http://127.0.0.1:{cls.port}",
            "no_proxy": "127.0.0.1,localhost",
            "NO_PROXY": "127.0.0.1,localhost",
        })
        cls._env.start()

    @classmethod
    def tearDownClass(cls):
        cls._env.stop()
        cls.server.shutdown()
        cls.server.server_close()

    def _ctx(self) -> RunContext:
        tmp = tempfile.mkdtemp(prefix="collab_")
        scope = Scope({"ips": ["127.0.0.1"], "min_interval_seconds": 0})
        return RunContext(scope, Audit(Path(tmp) / "audit.jsonl"), Path(tmp) / "evidence")

    def test_new_generates_payload(self):
        result = CollaboratorAdapter().run({"action": "new"}, self._ctx())
        self.assertEqual(result.data["payload"], "abc123.oastify.com")
        self.assertEqual(result.data["payload_id"], "abc123")
        self.assertIn("abc123.oastify.com", result.summary)

    def test_poll_filters_by_payload_id(self):
        _BridgeHandler.interactions = [
            {"id": "abc123", "type": "DNS"},
            {"id": "other999", "type": "DNS"},
        ]
        result = CollaboratorAdapter().run(
            {"action": "poll", "payload_id": "abc123", "wait_seconds": 0}, self._ctx())
        self.assertEqual(len(result.data["interactions"]), 1)
        self.assertEqual(result.data["interactions"][0]["id"], "abc123")
        self.assertEqual(len(result.data["findings"]), 1)
        self.assertTrue(result.data["findings"][0]["verified"])

    def test_poll_waits_and_finds_late_interaction(self):
        _BridgeHandler.interactions = []
        adapter = CollaboratorAdapter()
        ctx = self._ctx()

        def add_later():
            import time
            time.sleep(2.5)
            _BridgeHandler.interactions = [{"id": "abc123", "type": "DNS"}]

        threading.Thread(target=add_later, daemon=True).start()
        result = adapter.run(
            {"action": "poll", "payload_id": "abc123", "wait_seconds": 8}, ctx)
        self.assertEqual(len(result.data["interactions"]), 1)

    def test_bridge_down_reports_error(self):
        with mock.patch.dict(os.environ, {"CAMTY_COLLAB_BRIDGE": "http://127.0.0.1:1"}):
            result = CollaboratorAdapter().run({"action": "new"}, self._ctx())
        self.assertIn("error", result.data)
        self.assertIn("不可用", result.summary)


if __name__ == "__main__":
    unittest.main()
