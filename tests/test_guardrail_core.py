"""审计日志的并发追加、损坏尾行恢复与凭据脱敏回归。"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

from camty.guardrail.audit import Audit, AuditError, redact_args, verify_file


def no_audit_env() -> mock._patch_dict:
    """移除审计 key 与恢复开关，保证用例不受外部环境影响。"""
    env = {k: v for k, v in os.environ.items()
           if k not in ("CAMTY_AUDIT_KEY", "CAMTY_AUDIT_RECOVER")}
    return mock.patch.dict(os.environ, env, clear=True)


def no_recover_env() -> mock._patch_dict:
    env = {k: v for k, v in os.environ.items() if k != "CAMTY_AUDIT_RECOVER"}
    return mock.patch.dict(os.environ, env, clear=True)


_CHILD = textwrap.dedent(
    """
    import sys
    sys.path.insert(0, sys.argv[1])
    from camty.guardrail.audit import Audit
    audit = Audit(sys.argv[2])
    for i in range(10):
        audit.record(sys.argv[3] + str(i), {"i": i})
    """
)


class TestAuditCrossProcess(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "audit.jsonl"

    def test_interleaved_instances_keep_chain(self):
        a, b = Audit(self.path), Audit(self.path)
        a.record("a", {})
        b.record("b", {})
        b.record("b2", {})
        a.record("a2", {})
        ok, bad = Audit(self.path).verify()
        self.assertTrue(ok)
        self.assertEqual([e["adapter"] for e in a.entries()], ["a", "b", "b2", "a2"])
        self.assertEqual([e["seq"] for e in a.entries()], [1, 2, 3, 4])
        self.assertEqual(a.snapshot(), (4, a.entries()[-1]["hash"]))
        self.assertTrue((Path(self.tmp.name) / "audit.jsonl.lock").exists())

    def test_cross_process_appends_keep_chain(self):
        """引擎实例（链头在内存里）+ 外部进程对同一文件追加：不断链、seq 不重不漏。"""
        root = str(Path(__file__).resolve().parent.parent)
        engine = Audit(self.path)
        engine.record("engine", {"n": 0})
        script = Path(self.tmp.name) / "child.py"
        script.write_text(_CHILD, encoding="utf-8")
        env = {k: v for k, v in os.environ.items()
               if k not in ("CAMTY_AUDIT_KEY", "CAMTY_AUDIT_RECOVER")}
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        procs = [subprocess.Popen([sys.executable, str(script), root, str(self.path), f"p{i}-"],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
                 for i in range(3)]
        try:
            for proc in procs:
                _out, err = proc.communicate(timeout=60)
                self.assertEqual(proc.returncode, 0, err)
        finally:
            for proc in procs:
                if proc.poll() is None:
                    proc.kill()
        for i in range(5):  # 引擎用旧实例继续写：追加前必须核对尾部
            engine.record(f"engine{i}", {"n": i})
        ok, bad, problem = verify_file(self.path)
        self.assertTrue(ok, f"{bad}: {problem}")
        entries = Audit(self.path).entries()
        self.assertEqual(len(entries), 36)
        self.assertEqual([e["seq"] for e in entries], list(range(1, 37)))
        self.assertEqual(engine.snapshot()[0], 36)


class TestAuditDamagedTail(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "audit.jsonl"

    def _two_records_then_truncate_last(self) -> bytes:
        audit = Audit(self.path)
        audit.record("x", {"v": 1})
        audit.record("y", {"v": "a" * 200})
        raw = self.path.read_bytes()
        self.path.write_bytes(raw[: len(raw) - 90])  # 进程被杀：最后一行写到一半
        return raw

    def test_verify_reports_truncated_tail_without_raising(self):
        with no_recover_env():
            self._two_records_then_truncate_last()
            ok, bad, problem = verify_file(self.path)
        self.assertFalse(ok)
        self.assertEqual(bad, 1)
        self.assertIn("第 2 行损坏", problem)
        self.assertIn("写到一半", problem)

    def test_instance_verify_after_external_damage(self):
        with no_recover_env():
            audit = Audit(self.path)
            audit.record("x", {})
            self.path.write_bytes(b'{"ts": "2024", "adapter": "half"')  # 外部把文件改写成一截
            ok, bad = audit.verify()
        self.assertFalse(ok)
        self.assertEqual(bad, 0)
        self.assertIn("损坏", audit.last_problem)
        self.assertEqual(audit.entries(), [], "损坏行在展示用的 entries() 里跳过")

    def test_init_on_damaged_tail_raises_with_recover_hint(self):
        with no_recover_env():
            self._two_records_then_truncate_last()
            with self.assertRaises(AuditError) as ctx:
                Audit(self.path)
        self.assertIn("第 2 行损坏", str(ctx.exception))
        self.assertIn("CAMTY_AUDIT_RECOVER=1", str(ctx.exception))
        self.assertIn(str(self.path), str(ctx.exception))

    def test_explicit_recovery_continues_from_last_good_record(self):
        raw = self._two_records_then_truncate_last()
        last_good_hash = json.loads(raw.split(b"\n")[0])["hash"]
        before = self.path.read_bytes()
        with mock.patch.dict(os.environ, {"CAMTY_AUDIT_RECOVER": "1"}):
            audit = Audit(self.path)
            audit.record("after", {"k": 1})
        self.assertTrue(self.path.read_bytes().startswith(before), "损坏行原文保留，不改写")
        entries = audit.entries()
        self.assertEqual([e["adapter"] for e in entries], ["x", "audit-recover", "after"])
        self.assertEqual(entries[1]["prev"], last_good_hash)
        self.assertEqual(entries[1]["seq"], 2)
        self.assertEqual(entries[2]["prev"], entries[1]["hash"])
        ok, bad, problem = verify_file(self.path)
        self.assertFalse(ok, "损坏行仍在文件里：验链如实报断")
        self.assertEqual(bad, 1)
        self.assertIn("第 2 行损坏", problem)
        again = Audit(self.path)  # 损坏行不再在尾部：新实例可以继续写
        again.record("again", {})
        self.assertEqual([e["adapter"] for e in again.entries()], ["x", "audit-recover", "after", "again"])

    def test_open_writer_rejects_each_retry_without_changing_bytes(self):
        with no_audit_env():
            audit = Audit(self.path)
            Audit(self.path).record("peer", {})
            with self.path.open("ab") as stream:
                stream.write(b'\n{"value":"unfinished')
            before = self.path.read_bytes()
            for _ in range(2):
                with self.assertRaisesRegex(AuditError, "第 3 行损坏"):
                    audit.record("blocked", {})
                self.assertEqual(self.path.read_bytes(), before)

    def test_open_writer_recovers_once_without_copying_damaged_text(self):
        fragment = '{"api_key":"FAKE-审计样本"\r'.encode("utf-8")
        with no_audit_env():
            audit = Audit(self.path)
            Audit(self.path).record("peer", {})
            with self.path.open("ab") as stream:
                stream.write(b"\r\n" + fragment)
            before = self.path.read_bytes()
            with self.assertRaises(AuditError) as ctx:
                audit.record("blocked", {})
            with mock.patch.dict(os.environ, {"CAMTY_AUDIT_RECOVER": "1"}):
                audit.record("after", {})
                audit.record("again", {})

        error = str(ctx.exception)
        self.assertNotIn("FAKE-审计样本", error)
        self.assertNotIn("api_key", error)
        self.assertIn("第 3 行损坏", error)
        self.assertIn(f"{len(fragment)} 字节", error)
        raw = self.path.read_bytes()
        self.assertTrue(raw.startswith(before + b"\r\n"))
        self.assertNotIn("FAKE-审计样本".encode(), raw[len(before):])
        entries = audit.entries()
        self.assertEqual([e["adapter"] for e in entries], ["peer", "audit-recover", "after", "again"])
        self.assertEqual(entries[1]["args"], {"damaged_line": 3, "damaged_bytes": len(fragment)})
        self.assertEqual([e["seq"] for e in entries], [1, 2, 3, 4])
        self.assertEqual([e["prev"] for e in entries[1:]], [e["hash"] for e in entries[:-1]])
        self.assertEqual(audit.snapshot(), (5, entries[-1]["hash"]))

    def test_peer_recovery_after_snapshot_does_not_duplicate_marker(self):
        with no_audit_env():
            audit = Audit(self.path)
            self.path.write_bytes(b'{"value":"unfinished\n\n')
            with self.assertRaises(AuditError):
                audit.record("blocked", {})
            with mock.patch.dict(os.environ, {"CAMTY_AUDIT_RECOVER": "1"}):
                self.assertEqual(audit.snapshot(), (1, ""))
                self.assertEqual(self.path.read_bytes(), b'{"value":"unfinished\n\n')
                Audit(self.path).record("peer", {})
            audit.record("after", {})
        entries = audit.entries()
        self.assertEqual([e["adapter"] for e in entries], ["audit-recover", "peer", "after"])
        self.assertEqual(entries[0]["args"]["damaged_line"], 1)
        self.assertEqual(audit.snapshot(), (4, entries[-1]["hash"]))

    def test_same_size_damage_rejects_each_retry(self):
        with no_audit_env():
            audit = Audit(self.path)
            audit.record("first", {})
            original = self.path.read_bytes()
            end = original.rindex(b"}")
            damaged = original[:end] + b"]" + original[end + 1:]
            self.path.write_bytes(damaged)
            for _ in range(2):
                with self.assertRaisesRegex(AuditError, "第 1 行损坏"):
                    audit.record("blocked", {})
                self.assertEqual(self.path.read_bytes(), damaged)

    def test_old_writer_accepts_unobserved_peer_recovery(self):
        with no_audit_env():
            audit = Audit(self.path)
            audit.record("first", {})
            audit.record("second", {})
            original = self.path.read_bytes()
            damaged = original[:-20]
            self.path.write_bytes(damaged)
            with mock.patch.dict(os.environ, {"CAMTY_AUDIT_RECOVER": "1"}):
                Audit(self.path)
            recovered = self.path.read_bytes()
            self.assertGreater(len(recovered), len(original))
            self.assertTrue(recovered.startswith(damaged))
            audit.record("after", {})
            self.assertTrue(self.path.read_bytes().startswith(recovered))
            entries = audit.entries()
            self.assertEqual([e["adapter"] for e in entries], ["first", "audit-recover", "after"])
            self.assertEqual(entries[1]["args"]["damaged_line"], 2)
            self.assertEqual([e["seq"] for e in entries], [1, 2, 3])
            self.assertEqual([e["prev"] for e in entries[1:]], [e["hash"] for e in entries[:-1]])
            self.assertEqual(audit.snapshot(), (4, entries[-1]["hash"]))

    def test_cut_at_record_boundary_preserves_truncation_diagnostic(self):
        with no_audit_env():
            audit = Audit(self.path)
            audit.record("first", {})
            intact = self.path.read_bytes()
            audit.record("removed", {})
            anchor = audit.snapshot()
            self.path.write_bytes(intact)
            self.assertEqual(audit.snapshot(), anchor)
            self.assertIn("被截短", audit.last_problem)
            self.assertEqual(self.path.read_bytes(), intact)
            audit.record("after", {})
            first, after = audit.entries()
            self.assertEqual([first["adapter"], after["adapter"]], ["first", "after"])
            self.assertEqual((after["seq"], after["prev"]), (3, anchor[1]))
            self.assertEqual(audit.verify(), (False, 1))
            self.assertIn("第 2 行 prev", audit.last_problem)

    def test_known_record_cut_short_rejects_until_peer_recovers(self):
        with no_audit_env():
            audit = Audit(self.path)
            audit.record("first", {})
            audit.record("second", {})
            before = self.path.read_bytes()[:-20]
            self.path.write_bytes(before)
            for _ in range(2):
                with self.assertRaisesRegex(AuditError, "第 2 行损坏"):
                    audit.record("blocked", {})
                self.assertEqual(self.path.read_bytes(), before)
            with mock.patch.dict(os.environ, {"CAMTY_AUDIT_RECOVER": "1"}):
                Audit(self.path).record("peer", {})
            audit.record("after", {})
            entries = audit.entries()
            self.assertEqual([e["adapter"] for e in entries], ["first", "audit-recover", "peer", "after"])
            self.assertEqual([e["seq"] for e in entries], [1, 2, 3, 4])
            self.assertEqual([e["prev"] for e in entries[1:]], [e["hash"] for e in entries[:-1]])
            self.assertEqual(audit.snapshot(), (5, entries[-1]["hash"]))

    def test_peer_can_finish_partial_record_after_refusal(self):
        with no_audit_env():
            audit = Audit(self.path)
            complete = self._two_records_then_truncate_last()
            partial = self.path.read_bytes()
            with self.assertRaises(AuditError):
                audit.record("blocked", {})
            with self.path.open("ab") as stream:
                stream.write(complete[len(partial):])
            audit.record("after", {})
            self.assertEqual(audit.verify(), (True, None))
            self.assertEqual([e["adapter"] for e in audit.entries()], ["x", "y", "after"])
            self.assertEqual(audit.snapshot(), (3, audit.entries()[-1]["hash"]))

    def test_mid_file_garbage_is_flagged_but_does_not_block(self):
        with no_recover_env():
            audit = Audit(self.path)
            audit.record("x", {})
            audit.record("y", {})
            lines = self.path.read_bytes().split(b"\n")
            lines.insert(1, b"garbage not json")
            self.path.write_bytes(b"\n".join(lines))
            ok, bad, problem = verify_file(self.path)
            audit2 = Audit(self.path)  # 中间损坏：链头取最后一条完好记录，构造不报错
            audit2.record("z", {})
        self.assertFalse(ok)
        self.assertEqual(bad, 1)
        self.assertIn("第 2 行损坏", problem)
        self.assertEqual([e["adapter"] for e in audit2.entries()], ["x", "y", "z"])

    def test_non_object_json_line_is_flagged(self):
        other = Path(self.tmp.name) / "b.jsonl"
        other.write_bytes(b"null\n")
        ok, bad, problem = verify_file(other)
        self.assertFalse(ok)
        self.assertEqual(bad, 0)
        self.assertIn("不是审计记录", problem)

    def test_complete_last_line_without_newline_continues_cleanly(self):
        """最后一行是完整 JSON 但没有结尾换行（外部工具写的旧文件）：不是损坏，
        正常续链，追加前自动补换行，新记录不会粘到它后面。"""
        with no_recover_env():
            audit = Audit(self.path)
            audit.record("x", {})
            audit.record("y", {})
            self.path.write_bytes(self.path.read_bytes().split(b"\n")[0].rstrip(b"\r"))
            audit2 = Audit(self.path)
            audit2.record("z", {})
        ok, bad, problem = verify_file(self.path)
        self.assertTrue(ok, problem)
        self.assertEqual([e["adapter"] for e in audit2.entries()], ["x", "z"])
        self.assertEqual([e["seq"] for e in audit2.entries()], [1, 2])


class TestAuditRedaction(unittest.TestCase):
    ARGS = {
        "domain_user": "u", "domain_pass": "S3cret!", "nthash": "a" * 32,
        "c2_token": "tok-1", "Cookie": "sid=abc", "session_name": "a", "finding_id": "F-1",
        "c2_url": "http://10.0.0.5:4444", "headers": {"Authorization": "Bearer xyz", "X-Ok": "1"},
        "api_key": "k", "hashes": ["h1", "h2"], "n": 3,
    }

    def test_redact_args_replaces_credentials_and_keeps_identifiers(self):
        out = redact_args(self.ARGS)
        self.assertEqual(out["domain_pass"], "<redacted:len=7>")
        self.assertEqual(out["nthash"], "<redacted:len=32>")
        self.assertEqual(out["c2_token"], "<redacted:len=5>")
        self.assertEqual(out["Cookie"], "<redacted:len=7>")
        self.assertEqual(out["headers"]["Authorization"], "<redacted:len=10>")
        self.assertEqual(out["api_key"], "<redacted:len=1>")
        self.assertEqual(out["hashes"], "<redacted:len=2>")
        self.assertEqual(out["session_name"], "a")
        self.assertEqual(out["finding_id"], "F-1")
        self.assertEqual(out["c2_url"], "http://10.0.0.5:4444")
        self.assertEqual(out["domain_user"], "u")
        self.assertEqual(out["headers"]["X-Ok"], "1")
        self.assertEqual(out["n"], 3)
        self.assertEqual(self.ARGS["domain_pass"], "S3cret!", "不改入参")
        self.assertEqual(self.ARGS["hashes"], ["h1", "h2"])

    def test_record_writes_redacted_args(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            with no_audit_env():
                Audit(path).record("secretsdump", self.ARGS, note="n")
            text = path.read_text(encoding="utf-8")
        self.assertNotIn("S3cret!", text)
        self.assertNotIn("a" * 32, text)
        self.assertNotIn("Bearer xyz", text)
        self.assertNotIn("h1", text)
        self.assertIn("F-1", text)
        self.assertIn("<redacted:len=7>", text)
