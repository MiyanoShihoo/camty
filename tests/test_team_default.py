"""多 agent 团队默认启用：CLI/API 默认值与 cmd_engine 路由行为。"""

from __future__ import annotations

import argparse
import unittest
from unittest import mock

from camty import cli


class TestEngineCliDefaults(unittest.TestCase):
    def _parse(self, argv: list[str]) -> argparse.Namespace:
        captured: list[argparse.Namespace] = []

        def fake_cmd_engine(args: argparse.Namespace) -> None:
            captured.append(args)

        with mock.patch.object(cli, "cmd_engine", fake_cmd_engine), \
                mock.patch.object(cli.banner, "show"):
            cli.main(argv)
        self.assertEqual(len(captured), 1)
        return captured[0]

    def test_engine_default_enables_agent(self):
        args = self._parse(["engine", "engagement.yaml"])
        self.assertIs(args.agent, True)

    def test_engine_no_agent_disables(self):
        args = self._parse(["engine", "engagement.yaml", "--no-agent"])
        self.assertIs(args.agent, False)

    def test_engine_explicit_agent_enables(self):
        args = self._parse(["engine", "engagement.yaml", "--agent"])
        self.assertIs(args.agent, True)


class TestEngineRequestDefault(unittest.TestCase):
    def test_agent_default_true_and_can_disable(self):
        try:
            from camty.api.app import EngineRequest
        except ImportError as exc:  # fastapi 是可选依赖
            self.skipTest(f"fastapi 不可用: {exc}")
        self.assertIs(EngineRequest().agent, True)
        self.assertIs(EngineRequest(agent=False).agent, False)


class TestCmdEngineRouting(unittest.TestCase):
    def _run_cmd_engine(self, agent: bool) -> tuple[mock.MagicMock, mock.MagicMock]:
        class _Eng:
            def __init__(self, path):
                self.path = path
                self.context: dict = {}
                self.cfg: dict = {}

            def save_state(self) -> None:
                pass

        engine_instance = mock.MagicMock()
        engine_instance.run.return_value = True
        router_instance = mock.MagicMock()
        args = argparse.Namespace(
            engagement="engagement.yaml", var=[], agent=agent,
            workers=4, budget=None, traffic=False, traffic_port=8899,
        )
        with mock.patch.object(cli, "Engagement", _Eng), \
                mock.patch.object(cli, "LLMRouter", return_value=router_instance) as router_cls, \
                mock.patch.object(cli, "Engine", return_value=engine_instance) as engine_cls, \
                mock.patch.object(cli, "_notify"):
            cli.cmd_engine(args)
        return router_cls, engine_cls

    def test_default_creates_llm_router(self):
        router_cls, engine_cls = self._run_cmd_engine(agent=True)
        router_cls.assert_called_once_with()
        engine_cls.assert_called_once()
        self.assertIsNotNone(engine_cls.call_args.kwargs["router"])

    def test_no_agent_skips_llm_router(self):
        router_cls, engine_cls = self._run_cmd_engine(agent=False)
        router_cls.assert_not_called()
        engine_cls.assert_called_once()
        self.assertIsNone(engine_cls.call_args.kwargs["router"])
