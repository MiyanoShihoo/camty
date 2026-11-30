"""planner_skill 注入通道回归：规划者开局直接读取配置技能的方法论正文。

对应指令：内置 agent-orchestrator 编排技能并让引擎直接读取调用——
配置 planner_skill: <技能名> → 技能库加载正文进规划者 system 提示词
（沿用 skill-lookup 根目录探测与 6000 字符截断），缺失时静默降级。
"""

import os
import tempfile
import unittest
from pathlib import Path

from camty.agent.engine import Engine, PLANNER_SYSTEM
from tests.test_artex_port import build_registry, make_eng
from tests.test_engine_fixes import MockRouter, _plan


def _planner_systems(router) -> list[str]:
    return [m["content"] for role, msgs in router.calls if role == "decide"
            for m in msgs if m.get("role") == "system"]


class TestPlannerSkillInjection(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def _with_extra_skills(self, skill_root: Path, cfg: dict) -> dict:
        """夹具技能库：CAMTY_SKILL_EXTRA_DIRS 指向临时根（用完恢复）。"""
        old = os.environ.get("CAMTY_SKILL_EXTRA_DIRS")
        os.environ["CAMTY_SKILL_EXTRA_DIRS"] = str(skill_root)
        self.addCleanup(lambda: os.environ.__setitem__(
            "CAMTY_SKILL_EXTRA_DIRS", old) if old is not None
            else os.environ.pop("CAMTY_SKILL_EXTRA_DIRS", None))
        return cfg

    def test_planner_skill_injected(self):
        skill_root = Path(self.tmp) / "skills"
        (skill_root / "zskill-orch").mkdir(parents=True)
        (skill_root / "zskill-orch" / "SKILL.md").write_text(
            "# 编排方法论\nORCH_MARKER_X 证据优先，单决策推进，独立评审。", encoding="utf-8")
        cfg = self._with_extra_skills(skill_root, {"planner_skill": "zskill-orch"})
        eng = make_eng(self.tmp, extra_cfg=cfg)
        router = MockRouter([_plan(), _plan("done")])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        engine.run()
        systems = _planner_systems(router)
        self.assertTrue(systems, "规划者应至少被调用一次")
        self.assertIn("ORCH_MARKER_X", systems[0],
                      "planner_skill 配置的技能正文应注入规划者 system 提示词")
        self.assertIn("方法论技能注入", systems[0],
                      "注入块应带总标注")
        self.assertIn("技能（zskill-orch", systems[0],
                      "注入块应带来源标注（技能名）")
        eng.close()

    def test_planner_skill_multi_injected(self):
        """多技能「,」分隔：全部加载、按序拼接、来源独立标注。"""
        skill_root = Path(self.tmp) / "skills"
        (skill_root / "zskill-orch").mkdir(parents=True)
        (skill_root / "zskill-orch" / "SKILL.md").write_text(
            "# 编排方法论\nORCH_MARKER_X 证据优先。", encoding="utf-8")
        (skill_root / "zskill-battle").mkdir(parents=True)
        (skill_root / "zskill-battle" / "SKILL.md").write_text(
            "# 战斗手册\nBATTLE_MARKER_Y 已测绘端点：/Login。", encoding="utf-8")
        cfg = self._with_extra_skills(skill_root, {"planner_skill": "zskill-orch, zskill-battle"})
        eng = make_eng(self.tmp, extra_cfg=cfg)
        router = MockRouter([_plan(), _plan("done")])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        engine.run()
        systems = _planner_systems(router)
        self.assertIn("ORCH_MARKER_X", systems[0], "第一个技能应注入")
        self.assertIn("BATTLE_MARKER_Y", systems[0], "第二个技能应注入")
        self.assertLess(systems[0].index("ORCH_MARKER_X"), systems[0].index("BATTLE_MARKER_Y"),
                        "多技能按配置顺序拼接")
        self.assertIn("技能（zskill-orch", systems[0])
        self.assertIn("技能（zskill-battle", systems[0])
        eng.close()

    def test_planner_skill_multi_partial_missing(self):
        """多技能中缺失者静默跳过，其余照常注入。"""
        skill_root = Path(self.tmp) / "skills"
        (skill_root / "zskill-orch").mkdir(parents=True)
        (skill_root / "zskill-orch" / "SKILL.md").write_text(
            "# 编排方法论\nORCH_MARKER_X 证据优先。", encoding="utf-8")
        cfg = self._with_extra_skills(
            skill_root, {"planner_skill": "zskill-orch,no-such-skill"})
        eng = make_eng(self.tmp, extra_cfg=cfg)
        router = MockRouter([_plan(), _plan("done")])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        engine.run()  # 缺失技能不得抛异常、不得阻断交战
        systems = _planner_systems(router)
        self.assertIn("ORCH_MARKER_X", systems[0], "存在的技能应照常注入")
        self.assertNotIn("no-such-skill", systems[0], "缺失技能不得留标注")
        eng.close()

    def test_missing_skill_degrades_silently(self):
        eng = make_eng(self.tmp, extra_cfg={"planner_skill": "no-such-skill"})
        router = MockRouter([_plan(), _plan("done")])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        engine.run()  # 技能缺失不得抛异常、不得阻断交战
        systems = _planner_systems(router)
        self.assertEqual(systems[0], PLANNER_SYSTEM,
                         "技能缺失时规划者提示词应与基线完全一致（静默降级）")
        eng.close()

    def test_no_config_no_block(self):
        eng = make_eng(self.tmp)
        router = MockRouter([_plan(), _plan("done")])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        engine.run()
        systems = _planner_systems(router)
        self.assertEqual(systems[0], PLANNER_SYSTEM,
                         "未配置 planner_skill 时不得注入任何块")
        eng.close()


class TestPriorKnowledgeHandoff(unittest.TestCase):
    """侦察接力：prior_knowledge_file 的资产注入规划者与 worker 共享上下文。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_seed_injected_into_planner_and_worker(self):
        seed = Path(self.tmp) / "seed.md"
        seed.write_text(
            "SEED_MARKER_X 已测绘端点：/Login POST(csrf,username,password)；"
            "已排除：SQLi（postId 框架层整数绑定）", encoding="utf-8")
        eng = make_eng(self.tmp, extra_cfg={"prior_knowledge_file": str(seed)})
        router = MockRouter([
            _plan(),
            {"content": "", "tool_calls": [
                {"id": "c1", "name": "mock-subfinder",
                 "arguments": {"domain": "example.com"}}]},
            {"content": "", "tool_calls": [
                {"id": "c2", "name": "report-result",
                 "arguments": {"verdict": "成功", "evidence": "完成"}}]},
            {"content": "完成", "tool_calls": []},
            _plan("done"),
        ])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        engine.run()
        systems = _planner_systems(router)
        users = [m["content"] for role, msgs in router.calls if role == "decide"
                 for m in msgs if m.get("role") == "user"]
        self.assertTrue(any("SEED_MARKER_X" in u for u in users),
                         "种子应注入规划者 user 提示词")
        self.assertTrue(any("SEED_MARKER_X" in s for s in systems),
                        "种子应注入 worker system 提示词")
        self.assertTrue(any("侦察接力" in u for u in users))
        eng.close()

    def test_missing_seed_degrades_silently(self):
        eng = make_eng(self.tmp,
                       extra_cfg={"prior_knowledge_file": "no/such/seed.md"})
        router = MockRouter([_plan(), _plan("done")])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        engine.run()  # 缺失不得抛异常、不得阻断交战
        users = [m["content"] for role, msgs in router.calls if role == "decide"
                 for m in msgs if m.get("role") == "user"]
        self.assertFalse(any("侦察接力" in u for u in users),
                         "种子缺失时不得注入接力块")
        eng.close()

    def test_seed_size_capped(self):
        seed = Path(self.tmp) / "big.md"
        seed.write_text("X" * 20000, encoding="utf-8")
        eng = make_eng(self.tmp, extra_cfg={"prior_knowledge_file": str(seed)})
        engine = Engine(eng, router=None, registry=build_registry())
        block = engine._prior_knowledge_block()
        self.assertLessEqual(len(block), 3000 + 200,
                             "种子注入块受 PRIOR_KNOWLEDGE_LIMIT 钳制")
        eng.close()


if __name__ == "__main__":
    unittest.main()
