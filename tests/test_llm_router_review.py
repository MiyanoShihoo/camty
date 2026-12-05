"""本地密钥库的原子保存、访问权限和防降级回归。"""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
import warnings
from pathlib import Path
from unittest import mock

import camty.llm.router as rt
from camty.llm import vault
from camty.llm.router import LLMError, LLMRouter, ProviderConfig


def _vault_process_writer(path, channel):
    with channel, contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.dict(os.environ, {"CAMTY_MASTER_KEY": "test-master", vault.PLAINTEXT_ENV: "0"}))
        if not vault.HAS_CRYPTO:
            stack.enter_context(mock.patch.object(rt, "encrypt_text", return_value={"encrypted": True, "payload": "fixture"}))
        router = LLMRouter(path)
        channel.send("ready")
        channel.recv()
        # A 在最终检查和 replace 之间等 B 的确切结果，缩短锁超时以快速覆盖保旧路径。
        try:
            with mock.patch.object(vault, "_LOCK_TIMEOUT_SECONDS", 0.1, create=True):
                router.save()
        except TimeoutError:
            channel.send("busy")
        else:
            channel.send("published")
        channel.recv()
        router.save()
        channel.send("published")


class TestVaultSave(unittest.TestCase):
    """L6：主密钥而无 cryptography 拒绝保存；无主密钥明文可用且有提醒；写入走原子替换。"""

    def test_master_key_without_cryptography_refuses_save(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault_path = Path(tmp) / "keys.json"
            with mock.patch.object(vault, "_fernet_cls", return_value=None), \
                 mock.patch.dict(os.environ, {"CAMTY_MASTER_KEY": "mp"}, clear=True):
                with self.assertRaises(LLMError) as ctx:
                    LLMRouter(vault_path=vault_path).set_provider(
                        "d", "openai", "https://d.example/v1", "sk-x", {})
            self.assertIn("pip install cryptography", str(ctx.exception))
            self.assertFalse(vault_path.exists(), "拒绝保存时不落任何文件")

    def test_optin_marked_plaintext_blob_roundtrip(self):
        """显式 CAMTY_ALLOW_PLAINTEXT_KEYS=1：标记明文 blob 落盘后 _load 能读回。"""
        with tempfile.TemporaryDirectory() as tmp:
            vault_path = Path(tmp) / "keys.json"
            env = {"CAMTY_MASTER_KEY": "mp", vault.PLAINTEXT_ENV: "1"}
            with mock.patch.object(vault, "_fernet_cls", return_value=None), \
                 mock.patch.dict(os.environ, env, clear=True), warnings.catch_warnings():
                warnings.simplefilter("ignore")
                LLMRouter(vault_path=vault_path).set_provider(
                    "d", "openai", "https://d.example/v1", "sk-x", {"decide": "m"})
            self.assertIs(json.loads(vault_path.read_text(encoding="utf-8"))["encrypted"], False)
            with mock.patch.dict(os.environ, {"CAMTY_MASTER_KEY": "mp"}, clear=True):
                cfg, model = LLMRouter(vault_path=vault_path).resolve("decide")
            self.assertEqual((cfg.name, cfg.api_key, model), ("d", "sk-x", "m"))

    def test_optin_cannot_overwrite_vault_encrypted_after_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "keys.json"
            router = LLMRouter(vault_path=path)
            protected = b'{"encrypted":true,"payload":"fixture"}'
            path.write_bytes(protected)
            env = {"CAMTY_MASTER_KEY": "test-master", vault.PLAINTEXT_ENV: "1"}
            with mock.patch.object(vault, "_fernet_cls", return_value=None), \
                 mock.patch.dict(os.environ, env), warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with self.assertRaisesRegex(LLMError, "明文"):
                    router.save()
            self.assertEqual(path.read_bytes(), protected)
            self.assertEqual(list(Path(tmp).iterdir()), [path])

    def test_plaintext_requires_readable_protection_marker(self):
        for master in ("", "test-master"):
            with self.subTest(has_master=bool(master)), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "keys.json"
                router = LLMRouter(vault_path=path)
                original = b'{"encrypted":true,"payload":"fixture"}'
                path.write_bytes(original)
                env = {"CAMTY_MASTER_KEY": master, vault.PLAINTEXT_ENV: "1"}
                with mock.patch.dict(os.environ, env), \
                     mock.patch.object(vault, "_fernet_cls", return_value=None), \
                     mock.patch.object(Path, "read_text", side_effect=OSError("read failed")), \
                     warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    with self.assertRaises((LLMError, OSError)):
                        router.save()
                self.assertEqual(path.read_bytes(), original)
                self.assertEqual(list(Path(tmp).iterdir()), [path])

    def test_plaintext_rechecks_target_before_publish_and_on_retry(self):
        protected = b'{"encrypted":true,"payload":"fixture"}'
        for stage in ("fsync", "retry"):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "keys.json"
                path.write_bytes(b"{}")
                router = LLMRouter(vault_path=path)
                real_fsync, real_replace = os.fsync, os.replace

                def flush(fd):
                    real_fsync(fd)
                    if stage == "fsync":
                        path.write_bytes(protected)

                def replace(src, dst):
                    if stage == "retry" and path.read_bytes() != protected:
                        path.write_bytes(protected)
                        raise PermissionError("sharing violation")
                    real_replace(src, dst)

                with mock.patch.dict(os.environ, {"CAMTY_MASTER_KEY": ""}), \
                     mock.patch("os.fsync", side_effect=flush), \
                     mock.patch("os.replace", side_effect=replace), mock.patch("time.sleep"), \
                     self.assertRaises(LLMError):
                    router.save()
                self.assertEqual(path.read_bytes(), protected)
                self.assertEqual(list(Path(tmp).iterdir()), [path])

    @unittest.skipUnless(os.name == "nt", "需要 Windows 文件 DACL")
    def test_windows_dacl_at_first_write_and_after_replace(self):
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            directory = root / "vault"
            directory.mkdir()
            path = directory / "keys.json"
            sid = "*S-1-5-32-546"  # BUILTIN\Guests，仅用于此临时目录的继承/拒绝 ACE
            icacls = str(Path(os.environ["SystemRoot"]) / "System32" / "icacls.exe")

            def acl(*args):
                subprocess.run([icacls, *args], check=True, capture_output=True)

            def dacl(file):
                snapshot = root / "acl.txt"
                acl(file, "/save", snapshot)
                return snapshot.read_text(encoding="utf-16-le").splitlines()[1]

            acl(directory, "/grant", sid + ":(OI)(CI)(R)")
            path.write_text("{}", encoding="utf-8")
            acl(path, "/deny", sid + ":(R)")
            real_fdopen = os.fdopen
            staged = []

            def before_write(fd, *args, **kwargs):
                stream = real_fdopen(fd, *args, **kwargs)
                try:
                    staged.append(dacl(next(directory.glob(".keys.json.*.tmp"))))
                except BaseException:
                    stream.close()
                    raise
                return stream

            for protected in (False, True):
                with self.subTest(protected=protected):
                    if protected:
                        acl(path, "/inheritance:d")
                    expected = dacl(path)
                    self.assertIn("(D;", expected)
                    staged.clear()
                    with mock.patch.dict(os.environ, {"CAMTY_MASTER_KEY": ""}), \
                         mock.patch("os.fdopen", side_effect=before_write), contextlib.redirect_stdout(io.StringIO()):
                        LLMRouter(vault_path=path).save()
                    self.assertEqual(staged, [expected], "临时文件在首次写入前须限制读取")
                    self.assertEqual(dacl(path), expected)
                    self.assertEqual(list(directory.iterdir()), [path])

    def test_two_processes_cannot_publish_between_check_and_replace(self):
        import multiprocessing

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "keys.json"
            original = b'{ }'
            path.write_bytes(original)
            router = LLMRouter(path)
            ctx = multiprocessing.get_context("spawn")
            parent, child = ctx.Pipe()
            process = ctx.Process(target=_vault_process_writer, args=(path, child))
            process.start()
            child.close()
            real_replace = os.replace
            observations = []

            def receive():
                self.assertTrue(parent.poll(15), "独立保存进程未响应")
                return parent.recv()

            def pause_before_replace(src, dst):
                parent.send("save")
                observations.append((receive(), path.read_bytes() == original))
                real_replace(src, dst)

            try:
                self.assertEqual(receive(), "ready")
                with mock.patch.dict(os.environ, {"CAMTY_MASTER_KEY": ""}), \
                     mock.patch("os.replace", side_effect=pause_before_replace), contextlib.redirect_stdout(io.StringIO()):
                    router.save()
                plain_after_a = "encrypted" not in json.loads(path.read_bytes())
                parent.send("save")
                self.assertEqual(receive(), "published")
                process.join(15)
                self.assertEqual(process.exitcode, 0)
            finally:
                parent.close()
                if process.is_alive():
                    process.terminate()
                    process.join(5)
                process.close()
            self.assertEqual(observations, [("busy", True)])
            self.assertTrue(plain_after_a)
            self.assertIs(json.loads(path.read_bytes())["encrypted"], True)
            with mock.patch.dict(os.environ, {"CAMTY_MASTER_KEY": ""}), self.assertRaises(LLMError):
                router.save()
            self.assertEqual(list(path.parent.iterdir()), [path])

    @unittest.skipUnless(os.name == "nt", "需要 Windows mandatory label")
    def test_windows_no_read_up_label_before_write_and_after_publish(self):
        import ctypes
        from ctypes import wintypes

        label = 0x10  # LABEL_SECURITY_INFORMATION，不请求审计 SACL
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "keys.json"
            path.write_bytes(b'{ }')
            default = vault._windows_security(path, label)
            set_label = vault._advapi.SetFileSecurityW
            set_label.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p)
            set_label.restype = wintypes.BOOL
            descriptor = ctypes.c_void_p()
            self.assertTrue(vault._from_sddl("S:(ML;;NR;;;ME)", 1, ctypes.byref(descriptor), None))
            try:
                self.assertTrue(set_label(str(path), label, descriptor), ctypes.get_last_error())
            finally:
                vault._kernel.LocalFree(descriptor)
            expected = vault._windows_security(path, label)
            self.assertNotEqual(expected, default)
            first_write = []
            real_fdopen = os.fdopen

            def before_write(fd, *args, **kwargs):
                stage, = path.parent.glob(".keys.json.*.tmp")
                first_write.append(vault._windows_security(stage, label))
                with self.assertRaises(PermissionError), stage.open("rb"):
                    pass
                return real_fdopen(fd, *args, **kwargs)

            with mock.patch.dict(os.environ, {"CAMTY_MASTER_KEY": ""}), \
                 mock.patch("os.fdopen", side_effect=before_write), contextlib.redirect_stdout(io.StringIO()):
                LLMRouter(path).save()
            self.assertEqual(first_write, [expected])
            self.assertEqual(vault._windows_security(path, label), expected)

            # 模拟文件系统接受设置却在回读时丢失标签。连明文写入流都不能打开。
            read_security = vault._windows_security
            original = path.read_bytes()

            def omit_staged_label(file, fields):
                return read_security(file, fields if file == path else fields & ~label)

            with mock.patch.dict(os.environ, {"CAMTY_MASTER_KEY": ""}), \
                 mock.patch.object(vault, "_windows_security", side_effect=omit_staged_label), \
                 mock.patch("os.fdopen") as writer, mock.patch("os.replace") as publish, \
                 self.assertRaises(OSError):
                LLMRouter(path).save()
            writer.assert_not_called()
            publish.assert_not_called()
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(read_security(path, label), expected)
            self.assertEqual(list(path.parent.iterdir()), [path])

    @unittest.skipUnless(os.name == "nt", "需要 Windows 真实共享冲突")
    def test_staging_readers_cannot_prevent_publish_or_cleanup(self):
        for persistent in (False, True):
            with self.subTest(persistent=persistent), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "keys.json"
                original = b'{ }'
                path.write_bytes(original)
                router = LLMRouter(path)
                real_replace = os.replace
                attempted = []
                with contextlib.ExitStack() as readers, mock.patch.dict(os.environ, {"CAMTY_MASTER_KEY": ""}):
                    target_reader = readers.enter_context(path.open("rb"))

                    def replace(src, dst):
                        if persistent or not attempted:
                            try:
                                readers.enter_context(Path(src).open("rb"))
                            except PermissionError:
                                attempted.append("denied")
                            else:
                                attempted.append("opened")
                        real_replace(src, dst)

                    def release_target(_delay):
                        if not persistent:
                            target_reader.close()

                    with mock.patch("os.replace", side_effect=replace), mock.patch("time.sleep", side_effect=release_target), \
                         contextlib.redirect_stdout(io.StringIO()):
                        if persistent:
                            with self.assertRaises(LLMError):
                                router.save()
                        else:
                            router.save()
                    self.assertEqual(path.read_bytes(), original if persistent else b'{}')
                    self.assertEqual(list(path.parent.iterdir()), [path])
                    self.assertEqual(attempted, ["denied"] * (3 if persistent else 1))

    @unittest.skipUnless(os.name == "nt", "需要 Windows 文件 DACL")
    def test_dacl_failure_leaves_file_and_permissions_intact(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "keys.json"
            original = b'{ }'
            path.write_bytes(original)
            permissions = vault.vault_permissions(path)
            router = LLMRouter(vault_path=path)
            with mock.patch.dict(os.environ, {"CAMTY_MASTER_KEY": ""}), \
                 mock.patch.object(vault, "_set_security", side_effect=OSError("ACL failure")), \
                 mock.patch("os.fdopen") as writer, mock.patch("os.replace") as replace, \
                 self.assertRaises(OSError):
                router.save()
            writer.assert_not_called()
            replace.assert_not_called()
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(vault.vault_permissions(path), permissions)
            self.assertEqual(list(Path(tmp).iterdir()), [path])

    @unittest.skipUnless(os.name == "posix", "需要 POSIX 权限位")
    def test_posix_temp_and_replacement_are_private(self):
        import stat

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "keys.json"
            path.write_bytes(b"{}")
            path.chmod(0o644)
            real_fsync = os.fsync
            modes = []

            def sync(fd):
                modes.append(stat.S_IMODE(os.fstat(fd).st_mode))
                real_fsync(fd)

            with mock.patch.dict(os.environ, {"CAMTY_MASTER_KEY": ""}), \
                 mock.patch("os.fsync", side_effect=sync), contextlib.redirect_stdout(io.StringIO()):
                LLMRouter(vault_path=path).save()
            self.assertEqual(modes, [0o600])
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    @unittest.skipUnless(os.name == "nt", "需要 Windows 共享冲突")
    def test_save_succeeds_after_real_sharing_violation_clears(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "keys.json"
            path.write_text("{}", encoding="utf-8")
            router = LLMRouter(vault_path=path)
            with path.open("rb") as reader, mock.patch.dict(os.environ, {"CAMTY_MASTER_KEY": ""}), \
                 mock.patch("time.sleep", side_effect=lambda delay: reader.close()) as sleep, \
                 contextlib.redirect_stdout(io.StringIO()):
                router.set_provider("test", "openai", "", "fixture", {})
            sleep.assert_called_once_with(0.2)
            self.assertEqual(list(json.loads(path.read_bytes())), ["test"])
            self.assertEqual(list(Path(tmp).iterdir()), [path])

    def test_no_master_key_saves_plaintext_with_hint(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault_path = Path(tmp) / "keys.json"
            out = io.StringIO()
            with mock.patch.dict(os.environ, {}, clear=True), contextlib.redirect_stdout(out):
                LLMRouter(vault_path=vault_path).set_provider(
                    "d", "openai", "https://d.example/v1", "sk-x", {"decide": "m"})
            self.assertEqual(json.loads(vault_path.read_text(encoding="utf-8"))["d"]["api_key"], "sk-x")
            self.assertIn("密钥以明文保存", out.getvalue())
            self.assertIn("CAMTY_MASTER_KEY", out.getvalue())

    def test_save_is_atomic_replace(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault_path = Path(tmp) / "keys.json"
            with mock.patch.dict(os.environ, {}, clear=True), \
                 mock.patch("os.replace", wraps=os.replace) as spy, \
                 mock.patch("os.fsync", wraps=os.fsync) as fsync_spy, \
                 contextlib.redirect_stdout(io.StringIO()):
                calls = mock.Mock()
                calls.attach_mock(spy, "replace")
                calls.attach_mock(fsync_spy, "fsync")
                LLMRouter(vault_path=vault_path).set_provider(
                    "d", "openai", "https://d.example/v1", "sk-x", {})
            self.assertEqual([c[0] for c in calls.mock_calls], ["fsync", "replace"],
                             "R2-07：临时文件落盘之后才替换")
            self.assertIsInstance(fsync_spy.call_args.args[0], int, "fsync 的是临时文件的描述符")
            tmp_name = Path(spy.call_args.args[0])
            self.assertEqual(Path(spy.call_args.args[1]), vault_path)
            self.assertEqual(tmp_name.parent, vault_path.parent, "临时文件与目标同目录，替换才是原子的")
            self.assertTrue(tmp_name.name.endswith(".tmp"))
            self.assertEqual([p.name for p in vault_path.parent.iterdir()], ["keys.json"])

    def test_transient_lock_on_replace_retries_then_succeeds(self):
        """R2-06：目标文件短暂被占（os.replace 报 PermissionError）——重试后保存成功，不留临时文件。"""
        with tempfile.TemporaryDirectory() as tmp:
            vault_path = Path(tmp) / "keys.json"
            real_replace = os.replace
            attempts = []

            def flaky_replace(src, dst):
                attempts.append(1)
                if len(attempts) == 1:
                    raise PermissionError(13, "Access is denied")
                return real_replace(src, dst)

            with mock.patch.dict(os.environ, {}, clear=True), \
                 mock.patch("os.replace", side_effect=flaky_replace), mock.patch("time.sleep") as sleep, \
                 contextlib.redirect_stdout(io.StringIO()):
                LLMRouter(vault_path=vault_path).set_provider(
                    "d", "openai", "https://d.example/v1", "sk-x", {})
            self.assertEqual(len(attempts), 2)
            self.assertEqual(sleep.call_args_list, [mock.call(0.2)], "两次尝试之间等 0.2s")
            self.assertEqual(json.loads(vault_path.read_text(encoding="utf-8"))["d"]["api_key"], "sk-x")
            self.assertEqual([p.name for p in vault_path.parent.iterdir()], ["keys.json"])

    @unittest.skipUnless(os.name == "nt", "只有 Windows 在目标文件被占用时拒绝替换")
    def test_locked_vault_raises_llmerror_without_leftover(self):
        """R2-06：keys.json 被别的进程占着——报 LLMError，旧文件完好、不留临时文件。"""
        with tempfile.TemporaryDirectory() as tmp:
            vault_path = Path(tmp) / "keys.json"
            with mock.patch.dict(os.environ, {}, clear=True), contextlib.redirect_stdout(io.StringIO()):
                router = LLMRouter(vault_path=vault_path)
                router.set_provider("old", "openai", "https://old.example/v1", "sk-old", {})
                router.providers["new"] = ProviderConfig("new", "openai", "https://new.example/v1", "sk-new", {})
                with open(vault_path, "r", encoding="utf-8"), mock.patch("time.sleep") as sleep, \
                     self.assertRaises(LLMError) as ctx:
                    router.save()
            self.assertIn("正被其他进程占用", str(ctx.exception))
            self.assertEqual(sleep.call_args_list, [mock.call(0.2), mock.call(0.2)], "共尝试 3 次")
            self.assertEqual([p.name for p in vault_path.parent.iterdir()], ["keys.json"], "临时文件已清理")
            self.assertEqual(list(json.loads(vault_path.read_text(encoding="utf-8"))), ["old"], "旧 keys.json 完好")

    def test_failed_replace_keeps_old_vault(self):
        """替换失败：原 keys.json 保持完整，临时文件被清理。"""
        with tempfile.TemporaryDirectory() as tmp:
            vault_path = Path(tmp) / "keys.json"
            with mock.patch.dict(os.environ, {}, clear=True), \
                 contextlib.redirect_stdout(io.StringIO()):
                router = LLMRouter(vault_path=vault_path)
                router.set_provider("old", "openai", "https://old.example/v1", "sk-old", {})
                router.providers["new"] = ProviderConfig(
                    "new", "openai", "https://new.example/v1", "sk-new", {})
                with mock.patch("os.replace", side_effect=OSError("disk full")), \
                     self.assertRaises(OSError):
                    router.save()
            self.assertEqual(list(json.loads(vault_path.read_text(encoding="utf-8"))), ["old"])
            self.assertEqual([p.name for p in vault_path.parent.iterdir()], ["keys.json"])
