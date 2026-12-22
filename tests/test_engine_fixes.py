"""引擎修复批次回归（R4/R5/R5b）：证据锚定完成判定 / blocked 释放 / 空计划守卫 /
重试 / 结果上报工具化 / blocked 重臂生命周期 / 台账引用与 infra 预算。

对应 buglog：BUG-01（mission 不进上下文）、BUG-02（blocked intent 楔死）、
BUG-03（worker 零重试）、BUG-06（空计划覆写）、BUG-08（done 恒真桩）、
BUG-09（标记验证 fail-closed）、BUG-10（规划者翻案守卫）、BUG-11（结果标记
协议不遵从 → report-result 工具化，工具上报为权威判定）、BUG-12（blocked
依赖饿死 → 重臂回收 + 预算耗尽标注 + 乒乓守卫）、BUG-13（findings=0 时
规划者凭空引用 F-001~F-005 → ledger_digest 空态禁止编造）、BUG-14（infra
失败与战术失败同权消耗重臂预算 → INFRA-FAIL 标记 + INFRA_EXTRA_BUDGET 加成）。
对应 R6：BUG-17（叙事成功换 done → verify 探针机械复验，done = 自报成功 +
探针通过；fail-closed：规格无效/工具不可用/异常/expect 落空一律判失败）。
"""

import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from camty.adapters.base import RunContext, ToolAdapter, ToolResult
from camty.agent.engine import (
    INFRA_EXTRA_BUDGET,
    MAX_RESPAWN,
    MODEL_ERROR_BACKOFF,
    MODEL_ERROR_RETRIES,
    PER_INTENT_STEPS,
    UNLIMITED_BUDGET,
    Engine,
    _is_infra_error,
)
from camty.agent.explore import ExplorationGraph, Todolist
from camty.agent.runner import TOOL_RESULT_LIMIT, tool_content_json
from camty.storage import StateDB
from tests.test_artex_port import build_registry, make_eng


class MockRouter:
    def __init__(self, script):
        self.script = list(script)
        self.calls = []

    def chat(self, role, messages, tools=None, timeout=None):
        self.calls.append((role, messages))
        return self.script.pop(0)


def _plan(items_status="pending"):
    return {"content": json.dumps({
        "todolist": [{"item_id": "T1", "title": "侦察", "depends_on": [],
                      "status": items_status, "note": ""}], "spawn": ["T1"]}),
        "tool_calls": []}


def _tool_call(cid="c1", name="mock-subfinder"):
    return {"content": "", "tool_calls": [
        {"id": cid, "name": name, "arguments": {"domain": "example.com"}}]}


def _report_call(cid="r1", verdict="成功", evidence=""):
    """BUG-11：worker 的 report-result 工具调用脚本项。"""
    return {"content": "", "tool_calls": [
        {"id": cid, "name": "report-result",
         "arguments": {"verdict": verdict, "evidence": evidence}}]}


def _summary(text):
    return {"content": text, "tool_calls": []}


_INFRA_NOTE = "INFRA-FAIL: Remote end closed connection without response"


def _infra_plan(items_status, note=""):
    """规划轮响应（note 可指定）：BUG-14 测试里规划者回显 INFRA-FAIL note。

    worker 死于供应商错误后 item note 带 INFRA-FAIL 标记，规划轮 merge 会以
    规划者输出的 note 覆写——脚本回显标记（真实规划者在 todolist summary 的
    note 片段里看得见它），下一轮重臂/死循环检测的预算加成才持续生效。
    """
    return {"content": json.dumps({
        "todolist": [{"item_id": "T1", "title": "侦察", "depends_on": [],
                      "status": items_status, "note": note}], "spawn": ["T1"]}),
        "tool_calls": []}


class _InfraRouter:
    """规划轮按脚本回放；worker 轮按脚本回放（None = 抛供应商连接重置）。

    规划调用（tools=None，worker 调用带工具列表）时快照 T1 note——"worker 死于
    infra 后 blocked note 含 INFRA-FAIL"的取证窗口在下一次规划 merge 覆写之前。
    """

    def __init__(self, eng, plan_script, worker_script):
        self.eng = eng
        self.plan_script = list(plan_script)
        self.worker_script = list(worker_script)
        self.planner_notes = []

    def chat(self, role, messages, tools=None, timeout=None):
        if tools is None:
            items = {i["item_id"]: i for i in Todolist(self.eng).items()}
            self.planner_notes.append((items.get("T1") or {}).get("note") or "")
            return self.plan_script.pop(0)
        action = self.worker_script.pop(0)
        if action is None:
            raise ConnectionError("Remote end closed connection without response")
        return action


def _items(eng):
    return {i["item_id"]: i for i in Todolist(eng).items()}


def _intents(eng):
    """按创建顺序返回意图节点（node_id 计数器单调递增）。"""
    return sorted((n for n in ExplorationGraph(eng).graph()["nodes"]
                   if n["kind"] == "intent"),
                  key=lambda n: int(n["node_id"].rsplit("-", 1)[1]))


class TestEvidenceAnchoredDone(unittest.TestCase):
    """BUG-08：done 需要真实适配器调用，纯叙事 = blocked。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_hollow_narrative_is_blocked(self):
        eng = make_eng(self.tmp)
        router = MockRouter([
            _plan(),                                     # 规划 1：派 D1
            {"content": "侦察完成（纯叙事无动作）", "tool_calls": []},  # D1 只总结 → blocked
            _plan("blocked"),                            # 规划 2：无 ready → 引擎重臂 T1（BUG-12）
            _plan(),                                    # 规划 3：重派 D2
            {"content": "仍无动作（纯叙事）", "tool_calls": []},      # D2 仍纯叙事 → blocked
            _plan("blocked"),                            # 规划 4：重派预算耗尽 → 收束
        ])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        engine.run()
        items = _items(eng)
        self.assertEqual(items["T1"]["status"], "blocked",
                         "纯叙事无真实工具调用的意图不得记 done")
        self.assertIsNone(items["T1"]["intent_id"],
                          "blocked 后 intent_id 必须释放（BUG-02），否则永久楔死")
        eng.close()

    def test_real_tool_call_with_success_marker_is_done(self):
        eng = make_eng(self.tmp)
        router = MockRouter([
            _plan(),
            _tool_call(),                                # 真实适配器调用
            {"content": "侦察完成：确认无注册入口\n[RESULT: 成功]", "tool_calls": []},
            _plan("done"),
        ])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        engine.run()
        items = {i["item_id"]: i for i in __import__("camty.agent.explore", fromlist=["Todolist"])
                 .Todolist(eng).items()}
        self.assertEqual(items["T1"]["status"], "done",
                         "真实工具调用 + [RESULT: 成功] 标记的意图应记 done")
        eng.close()


class TestPlannerCannotResurrect(unittest.TestCase):
    """BUG-10：规划者输出不得把 worker 判 blocked 的项翻成 done。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_planner_flip_blocked_to_done_is_guarded(self):
        eng = make_eng(self.tmp)
        # worker 真实调用后如实报告失败 → blocked；随后规划者输出 status=done 试图翻案
        # （一次直接翻 + 一次借重臂 pending 窗口翻），两次都必须被守卫拦下
        router = MockRouter([
            _plan(),
            _tool_call(),
            {"content": "登录尝试全部被拒\n[RESULT: 失败]", "tool_calls": []},
            _plan("done"),   # 规划者幻觉翻案 1：blocked → done
            _plan("done"),   # 规划者幻觉翻案 2：重臂 pending → done（两步翻案）
            _tool_call("c6"),  # 重臂后的 D2 真实调用
            {"content": "重派仍全部被拒\n[RESULT: 失败]", "tool_calls": []},  # D2 如实失败
            _plan("blocked"),  # 规划 4：重派预算耗尽 → 收束
        ])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        engine.run()
        items = _items(eng)
        self.assertEqual(items["T1"]["status"], "blocked",
                         "规划者不得把 blocked 项翻成 done——done 只能来自 worker 的成功判定")
        eng.close()


class TestEmptyPlanGuard(unittest.TestCase):
    """BUG-06：LLM 输出空 todolist 不得清空既有计划。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_empty_plan_preserves_existing(self):
        eng = make_eng(self.tmp)
        empty = {"content": json.dumps({"todolist": [], "spawn": []}), "tool_calls": []}
        router = MockRouter([
            _plan(),          # 规划 1：派 D1
            empty,            # D1 总结（无真实动作）→ blocked
            _plan("done"),    # 规划 2：无 ready → 引擎重臂 T1
            _plan(),          # 规划 3：重派 D2
            _tool_call("c2"),  # D2 真实调用
            {"content": "侦察完成：确认无注册入口\n[RESULT: 成功]", "tool_calls": []},
        ])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        engine.run()
        from camty.agent.explore import Todolist
        titles = [i["title"] for i in Todolist(eng).items()]
        self.assertIn("侦察", titles, "空计划输出不得清空既有 todolist")
        eng.close()


class TestMissionInPlannerPrompt(unittest.TestCase):
    """BUG-01：objective.mission 全文必须进规划者提示词。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_mission_reaches_planner(self):
        eng = make_eng(self.tmp, extra_cfg={
            "objective": {"title": "通关考试", "mission": "MISSION_MAGIC_TEXT 三阶段按序"}})
        router = MockRouter([_plan(), _plan("done")])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        engine.run()
        planner_prompts = [m for r, msgs in router.calls if r == "decide" for m in msgs
                           if m.get("role") == "user"]
        self.assertTrue(any("MISSION_MAGIC_TEXT" in m["content"] for m in planner_prompts),
                         "mission 全文应出现在规划者提示词")
        eng.close()


class TestWorkerRetry(unittest.TestCase):
    """BUG-03：worker 决策调用失败一次应重试而不是整杀意图。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_retry_survives_transient_failure(self):
        eng = make_eng(self.tmp)

        class FlakyRouter:
            def __init__(self):
                self.calls = 0
                self.script = [_plan(), _tool_call(),
                               {"content": "完成\n[RESULT: 成功]", "tool_calls": []}, _plan("done")]

            def chat(self, role, messages, tools=None, timeout=None):
                self.calls += 1
                if self.calls == 2:  # worker 第一次决策：瞬时抖动
                    raise RuntimeError("模拟瞬时网络错误")
                return self.script.pop(0)
        router = FlakyRouter()
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        engine.run()
        from camty.agent.explore import Todolist
        items = {i["item_id"]: i for i in Todolist(eng).items()}
        self.assertEqual(items["T1"]["status"], "done",
                         "一次瞬时失败后重试应成功，意图不得打成 blocked")
        eng.close()


class TestClaimedSuccess(unittest.TestCase):
    """BUG-09：done 验证的是结果标记，不是动作量——fail-closed。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def _run_worker(self, worker_summaries):
        """worker: 真实工具调用一次 → 总结收尾；失败用例走完整重臂周期后返回 item 状态。

        成功用例在首轮 objective 达成即收束（脚本尾部条目不消耗）；失败用例
        D1 blocked → 引擎重臂 → D2 同样总结 → 重派预算耗尽 → 收束。
        """
        eng = make_eng(self.tmp)
        router = MockRouter([
            _plan(),                                    # 规划 1：派 D1
            _tool_call(),                               # D1 真实调用
            {"content": worker_summaries, "tool_calls": []},  # D1 总结（按用例文本）
            _plan("blocked"),                           # 规划 2：无 ready → 引擎重臂 T1
            _plan(),                                    # 规划 3：重派 D2
            _tool_call("c3"),                           # D2 真实调用
            {"content": worker_summaries, "tool_calls": []},  # D2 同样总结（重派同结果）
            _plan("blocked"),                           # 规划 4：重派预算耗尽 → 收束
        ])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        engine.run()
        items = _items(eng)
        eng.close()
        return items

    def test_honest_failure_is_blocked(self):
        """动手但如实报告失败 → blocked（获得重派），不再机械记 done。"""
        items = self._run_worker("登录尝试 4 次全部被拒，未获得有效会话\n[RESULT: 失败]")
        self.assertEqual(items["T1"]["status"], "blocked")

    def test_success_marker_is_done(self):
        items = self._run_worker("侦察完成：确认无注册入口，登录仅支持已知凭据\n[RESULT: 成功]")
        self.assertEqual(items["T1"]["status"], "done")

    def test_missing_marker_fails_closed(self):
        """忘打标记 → 按失败处理（fail-closed），防止叙事漏网。"""
        items = self._run_worker("完成了，看起来都试过了（未打标记）")
        self.assertEqual(items["T1"]["status"], "blocked")


class TestReportResultTool(unittest.TestCase):
    """BUG-11：report-result 工具上报是判定的权威来源，文本标记降为遗留兜底。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_report_success_without_text_marker_is_done(self):
        """(a) 工具上报成功 + 真实调用 + 总结无文本标记 → done（工具判定生效）。"""
        eng = make_eng(self.tmp)
        router = MockRouter([
            _plan(),                                            # 规划 1：派 D1
            _tool_call(),                                       # D1 真实适配器调用
            _report_call("c2", "成功", "subfinder 实测返回 3 个子域"),  # 工具上报成功
            _summary("侦察完成：确认无注册入口（总结无 [RESULT:] 文本标记）"),
            _plan("done"),                                      # 备用规划轮
        ])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        self.assertTrue(engine.run())
        items = _items(eng)
        self.assertEqual(items["T1"]["status"], "done",
                         "report-result(成功) 应记 done，即使总结没有 [RESULT:] 文本标记")
        reports = [a for a in eng.db.load_activity() if a["tool"] == "report-result"]
        self.assertEqual(len(reports), 1, "工具上报应落一条过程记录")
        self.assertIn("成功", reports[0]["args_digest"])
        eng.close()

    def test_report_failure_overrides_text_success_marker(self):
        """(b) 工具上报失败 + 总结文本声称 [RESULT: 成功] → blocked（工具权威覆盖文本）。"""
        eng = make_eng(self.tmp)
        router = MockRouter([
            _plan(),                                        # 规划 1：派 D1
            _tool_call(),                                   # D1 真实调用
            _report_call("c2", "失败", "登录尝试 4 次全部被拒"),  # 工具上报失败
            _summary("虽然文本写着成功\n[RESULT: 成功]"),        # 文本标记成功（应被覆盖）
            _plan("blocked"),                              # 规划 2：无 ready → 引擎重臂 T1
            _plan(),                                        # 规划 3：重派 D2
            _tool_call("c4"),                               # D2 真实调用
            _report_call("c5", "成功", "重试后获得有效会话"),     # D2 工具上报成功
            _summary("第二次完成"),                          # D2 总结
            _plan("done"),                                  # 备用规划轮
        ])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        self.assertTrue(engine.run())
        intents = _intents(eng)
        self.assertEqual(len(intents), 2, "D1 失败 → 重臂 → D2：应恰好两次派发")
        self.assertEqual(intents[0]["status"], "blocked",
                         "工具上报失败必须覆盖总结文本里的 [RESULT: 成功]——"
                         "若文本标记仍生效，首个意图节点会是 done")
        self.assertEqual(intents[1]["status"], "done")
        items = _items(eng)
        self.assertEqual(items["T1"]["status"], "done", "重臂后 D2 成功 → 终态 done")
        eng.close()

    def test_report_success_without_real_calls_is_blocked(self):
        """(c) 工具上报成功但零真实调用 → 仍 blocked（BUG-08a fail-closed 不放松）。"""
        eng = make_eng(self.tmp)
        router = MockRouter([
            _plan(),                                    # 规划 1：派 D1
            _report_call("c1", "成功", "确认无此漏洞"),   # D1 只上报，零真实调用
            _summary("侦察完成：确认无此漏洞"),
            _plan("blocked"),                           # 规划 2：重臂
            _plan(),                                    # 规划 3：重派 D2
            _report_call("c3", "成功", "确认无此漏洞"),   # D2 仍零真实调用
            _summary("确认无此漏洞（无动作）"),
            _plan("blocked"),                           # 规划 4：重派预算耗尽 → 收束
        ])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        self.assertFalse(engine.run())
        items = _items(eng)
        self.assertEqual(items["T1"]["status"], "blocked",
                         "report-result 不计入真实产出（BUG-08a）：上报成功但零真实调用"
                         "仍 fail-closed 判 blocked")
        eng.close()


class TestBlockedRearm(unittest.TestCase):
    """BUG-12：blocked 生命周期——饥饿重臂 / 预算耗尽标注 / 规划者乒乓守卫。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_honest_failure_rearms_then_succeeds(self):
        """(d) 诚实失败 → 引擎自动重臂 → 第二次派发成功 → 终态 done，且恰好两次派发。"""
        eng = make_eng(self.tmp)
        router = MockRouter([
            _plan(),                                   # 规划 1：派 D1
            _tool_call(),                              # D1 真实调用
            _summary("尝试被拒\n[RESULT: 失败]"),       # D1 诚实失败 → blocked
            _plan("blocked"),                          # 规划 2：无 ready → 引擎重臂 T1
            _plan(),                                   # 规划 3：重派 D2
            _tool_call("c4"),                          # D2 真实调用
            _summary("重派后完成\n[RESULT: 成功]"),     # D2 成功
            _plan("done"),                             # 备用规划轮
        ])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        self.assertTrue(engine.run())
        items = _items(eng)
        self.assertEqual(items["T1"]["status"], "done",
                         "重臂后的第二次派发成功应记 done（修复前 blocked 链永久冻结）")
        intents = _intents(eng)
        self.assertEqual(len(intents), 2, "应恰好两次 worker 派发（失败一次 + 重派一次）")
        self.assertEqual(engine._spawn_counts.get("T1"), 2)
        eng.close()

    def test_budget_exhaustion_annotates_and_terminates(self):
        """(e) 两次派发都失败 → note 标"重派预算耗尽"，无第三次派发，引擎收束。"""
        eng = make_eng(self.tmp)
        router = MockRouter([
            _plan(),                                   # 规划 1：派 D1
            _tool_call(),                              # D1 真实调用
            _summary("失败一\n[RESULT: 失败]"),
            _plan("blocked"),                          # 规划 2：重臂
            _plan(),                                   # 规划 3：重派 D2
            _tool_call("c4"),                          # D2 真实调用
            _summary("失败二\n[RESULT: 失败]"),
            _plan("blocked"),                          # 规划 4：预算耗尽 → 收束
        ])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        self.assertFalse(engine.run())
        items = _items(eng)
        self.assertEqual(items["T1"]["status"], "blocked")
        self.assertIn("重派预算耗尽", items["T1"]["note"] or "",
                      "预算耗尽的 blocked 项必须标注，供规划者重排依赖它的条目")
        intents = _intents(eng)
        self.assertEqual(len(intents), 2, "MAX_RESPAWN=2：最多两次派发，不得有第三次")
        eng.close()

    def test_pingpong_guard_terminates(self):
        """(f) 规划者每轮把重臂项翻回 blocked → 乒乓守卫拦重臂，引擎有限步收束。"""
        eng = make_eng(self.tmp)
        router = MockRouter([
            _plan(),                                   # 规划 1：派 D1
            _tool_call(),                              # D1 真实调用
            _summary("失败\n[RESULT: 失败]"),           # D1 失败 → blocked
            _plan("blocked"),                          # 规划 2：引擎重臂 T1
            _plan("blocked"),                          # 规划 3：规划者翻回 blocked → 守卫 → 收束
        ])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        engine.run()  # 必须返回：重臂不兑现成派发就不得再次重臂，不得无限循环
        items = _items(eng)
        self.assertEqual(items["T1"]["status"], "blocked")
        intents = _intents(eng)
        self.assertEqual(len(intents), 1,
                         "乒乓守卫：重臂未兑现成真实派发前不得再次重臂（只有 1 次派发）")
        self.assertNotIn("重派预算耗尽", items["T1"]["note"] or "",
                          "只派发 1 次遭规划者乒乓，不应标预算耗尽")
        eng.close()


class TestBlockedReleasesIntentStorage(unittest.TestCase):
    """BUG-02（storage 层）：mark blocked 同步释放 intent_id。"""

    def test_blocked_clears_intent_id(self):
        import sqlite3
        from pathlib import Path

        tmp = Path(tempfile.mkdtemp())
        eng = make_eng(str(tmp))
        try:
            from camty.agent.explore import Todolist
            todo = Todolist(eng)
            todo.replace([{"item_id": "T1", "title": "t", "depends_on": [],
                           "status": "pending", "intent_id": "I-001"}])
            eng.db.mark_todolist_item("T1", "blocked", note="测试阻塞")
            row = eng.db.conn.execute(
                "SELECT status, intent_id FROM todolist WHERE item_id='T1'").fetchone()
            self.assertEqual(row[0], "blocked")
            self.assertIsNone(row[1], "blocked 时 intent_id 应被释放")
        finally:
            eng.close()


class TestInfraFailBudget(unittest.TestCase):
    """BUG-14：infra 失败与战术失败同权消耗重臂预算 → INFRA-FAIL 加成。

    第五轮实验实录：crouter 连接重置/SSL EOF 杀死 worker，与诚实上报战术失败
    消耗完全相同的 MAX_RESPAWN 预算——T1-T4/T7/T9 六个项全部"预算耗尽"，
    大半死于网络错误而非战术失败。修复：worker 异常路径按 _is_infra_error 判定
    infra，note 加 INFRA-FAIL 前缀；重臂与死循环检测按 note 把该类项的预算
    提升为 MAX_RESPAWN + INFRA_EXTRA_BUDGET。战术失败语义不变（MAX_RESPAWN 封顶）。
    """

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_is_infra_error_classification(self):
        """分类：供应商/网络类（类型或消息特征）True；业务异常 False。"""
        self.assertTrue(_is_infra_error(ConnectionError("Remote end closed")),
                        "ConnectionError 属 infra")
        self.assertTrue(_is_infra_error(TimeoutError("LLM 请求超时（>120s）")),
                        "超时类异常属 infra")
        self.assertTrue(_is_infra_error(RuntimeError("网络错误: upstream reset")),
                        "router 层包装的网络错误消息属 infra（关键字路径）")
        self.assertFalse(_is_infra_error(ValueError("步骤 payload 不可解析")),
                          "业务解析异常是战术失败，不得吃 infra 加成")
        self.assertFalse(_is_infra_error(IndexError("pop from empty list")),
                          "脚本耗尽的 IndexError 是战术分类——既有重臂计数断言不受影响")

    def test_provider_http_5xx_classified_infra(self):
        """BUG-16：供应商 HTTP 5xx/渠道不可用必须判 infra——第六轮实录：
        crouter 间歇返回 "HTTP 500: ...可用渠道不存在"，曾被误判战术失败烧掉 T3 预算。"""
        self.assertTrue(_is_infra_error(RuntimeError(
            'HTTP 500: {"error":{"message":"分组 Pro 下模型 GLM-5.3 的可用渠道不存在（retry）"}}')),
            "供应商渠道不可用的 500 属 infra")
        self.assertTrue(_is_infra_error(RuntimeError("HTTP 503: service overloaded")),
                        "供应商过载 503 属 infra")
        self.assertTrue(_is_infra_error(RuntimeError("HTTP 429: rate limit exceeded")),
                        "限流 429 属 infra")


class TestPeriodicSave(unittest.TestCase):
    """BUG-15：findings 每批 worker 排空后落盘——被杀进程不丢内存台账。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_findings_persisted_per_drain_batch(self):
        eng = make_eng(self.tmp)
        saves = []
        orig_save = eng.save_state

        def counting_save():
            saves.append(1)
            orig_save()

        eng.save_state = counting_save
        # 两链条目制造三个规划轮次：T1 产出 → T2 消费 → 全 done 收束
        plan1 = {"todolist": [
            {"item_id": "T1", "title": "产出侦察", "depends_on": [], "status": "pending"},
            {"item_id": "T2", "title": "利用", "depends_on": ["T1"], "status": "pending"}],
            "spawn": ["T1"]}
        plan2 = {"todolist": [
            {"item_id": "T1", "title": "产出侦察", "depends_on": [], "status": "done"},
            {"item_id": "T2", "title": "利用", "depends_on": ["T1"], "status": "pending"}],
            "spawn": ["T2"]}
        plan3 = {"todolist": [
            {"item_id": "T1", "title": "产出侦察", "depends_on": [], "status": "done"},
            {"item_id": "T2", "title": "利用", "depends_on": ["T1"], "status": "done"}],
            "spawn": []}
        router = MockRouter([
            {"content": json.dumps(plan1), "tool_calls": []},        # planner 1
            _tool_call(cid="c1", name="mock-findings"),              # worker T1 真实调用
            {"content": "", "tool_calls": [
                {"id": "c2", "name": "report-result",
                 "arguments": {"verdict": "成功", "evidence": "产出 1 条 verified finding"}}]},
            {"content": "产出完成", "tool_calls": []},                # worker T1 总结
            {"content": json.dumps(plan2), "tool_calls": []},        # planner 2 → 派 T2
            _tool_call(cid="c4", name="mock-subfinder"),             # worker T2 真实调用
            {"content": "", "tool_calls": [
                {"id": "c5", "name": "report-result",
                 "arguments": {"verdict": "成功", "evidence": "利用完成"}}]},
            {"content": "利用完成", "tool_calls": []},                # worker T2 总结
            {"content": json.dumps(plan3), "tool_calls": []},        # planner 3 → 收束
        ])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        engine.run()
        self.assertGreaterEqual(len(saves), 2,
                                "每批 worker 排空后都应 save_state（旧语义只在 run() 返回后保存）")
        import sqlite3
        from pathlib import Path as _Path

        con = sqlite3.connect(str(_Path(self.tmp) / "engagements" / "port-eng" / "state.db"))
        try:
            count = con.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        finally:
            con.close()
        self.assertGreaterEqual(count, 1, "worker 产出的 finding 必须已持久化到 state.db")
        eng.close()

    def test_infra_failure_gets_extra_budget(self):
        """两次 infra 死亡吃加成预算重派，第 3 次派发成功 → done（战术预算下不可能）。

        R7-A 机制 4 适配：D1 首次派发内 model_error 原地重跑 2 次（每次含
        _chat_with_retry 二连死 = 6 个 None），重跑计数 per item 持续 → D2/D3
        无重跑额度（各 2 个 None）；退避 sleep 用 mock 压缩（真实 3s 不进套件）。
        """
        eng = make_eng(self.tmp)
        router = _InfraRouter(eng, plan_script=[
            _infra_plan("pending"),                   # 规划 1：派 D1
            _infra_plan("blocked", _INFRA_NOTE),      # 规划 2：无 ready → 重臂（预算 4）
            _infra_plan("pending", _INFRA_NOTE),      # 规划 3：重派 D2
            _infra_plan("blocked", _INFRA_NOTE),      # 规划 4：重臂（dispatches=2 < 4）
            _infra_plan("pending", _INFRA_NOTE),      # 规划 5：重派 D3
            _infra_plan("done"),                      # 收尾：全 done（备用，可能不消耗）
        ], worker_script=[
            None, None, None, None, None, None,       # D1：chat 二连死 ×（原始+2 次重跑）
            None, None,                                # D2：重跑额度耗尽，二连死即终
            _tool_call("c5"),                          # D3：真实适配器调用
            _report_call("c6", "成功", "供应商恢复后侦察完成"),
            _summary("第三次完成：供应商恢复，侦察拿到子域"),
        ])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        with mock.patch("time.sleep"):
            self.assertTrue(engine.run())
        items = _items(eng)
        self.assertEqual(items["T1"]["status"], "done",
                         "infra 加成预算允许第 3 次派发并成功——战术预算在第 2 次就耗尽")
        intents = _intents(eng)
        self.assertEqual(len(intents), 3, "恰好三次派发：infra 死亡 ×2 + 成功 ×1")
        self.assertEqual(intents[0]["status"], "blocked")
        self.assertEqual(intents[1]["status"], "blocked")
        self.assertEqual(intents[2]["status"], "done")
        # 中途 blocked note 取证：D1 infra 死亡后的第一次规划快照（merge 覆写前）
        self.assertIn("INFRA-FAIL", router.planner_notes[1],
                      "worker 死于供应商错误时 blocked note 必须带 INFRA-FAIL 标记")
        self.assertIn("INFRA-FAIL", router.planner_notes[3],
                      "D2 同样死于 infra——标记跨重臂轮持续生效")
        eng.close()

    def test_infra_budget_bounded(self):
        """恒 infra 死亡：恰好 MAX_RESPAWN+INFRA_EXTRA_BUDGET 次派发后永久 blocked。

        R7-A 机制 4 适配：D1 内含 2 次原地重跑（6 个 None），D2-D4 重跑额度
        已耗尽（各 2 个 None）——脚本共 12 个 None 恰好耗尽。
        """
        eng = make_eng(self.tmp)
        router = _InfraRouter(eng, plan_script=[
            _infra_plan("pending"),                   # 规划 1：派 D1
            _infra_plan("blocked", _INFRA_NOTE),      # 规划 2：重臂
            _infra_plan("pending", _INFRA_NOTE),      # 规划 3：重派 D2
            _infra_plan("blocked", _INFRA_NOTE),      # 规划 4：重臂（dispatches=2 < 4）
            _infra_plan("pending", _INFRA_NOTE),      # 规划 5：重派 D3
            _infra_plan("blocked", _INFRA_NOTE),      # 规划 6：重臂（dispatches=3 < 4）
            _infra_plan("pending", _INFRA_NOTE),      # 规划 7：重派 D4（count=3 ≤ 4 放行）
            _infra_plan("blocked", _INFRA_NOTE),      # 规划 8：dispatches=4 → 预算耗尽收束
        ], worker_script=[None] * 12)                 # D1: 6（含 2 重跑）+ D2-D4: 各 2
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        with mock.patch("time.sleep"):
            self.assertFalse(engine.run())             # 有限步收束，不得无限循环
        items = _items(eng)
        self.assertEqual(items["T1"]["status"], "blocked")
        self.assertIn("重派预算耗尽", items["T1"]["note"] or "",
                      "加成预算耗尽后必须标注，供规划者重排依赖条目")
        intents = _intents(eng)
        self.assertEqual(len(intents), MAX_RESPAWN + INFRA_EXTRA_BUDGET,
                         "infra 链路有界：恰好 MAX_RESPAWN+INFRA_EXTRA_BUDGET=4 次派发")
        self.assertFalse(router.worker_script, "worker 脚本恰好耗尽——无第 5 次派发")
        eng.close()

if __name__ == "__main__":
    unittest.main()


class TestUnlimitedBudgetDefault(unittest.TestCase):
    """预算默认无上限（用户指令）：None/非正数 → UNLIMITED_BUDGET 哨兵。

    除非用户明确要求（显式正整数），不代设步数上限；无上限经超大整数哨兵实现，
    切片/比较/剩余量算术全部安全（不用 float('inf')——intents[:inf] 会炸）。
    """

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_default_is_unlimited(self):
        eng = make_eng(self.tmp)
        engine = Engine(eng, router=None, registry=build_registry())
        self.assertEqual(engine.max_total_steps, UNLIMITED_BUDGET,
                         "省参调用不得引入上限——预算默认无上限（用户指令）")
        eng.close()

    def test_explicit_budget_respected(self):
        eng = make_eng(self.tmp)
        engine = Engine(eng, router=None, registry=build_registry(), max_total_steps=10)
        self.assertEqual(engine.max_total_steps, 10,
                         "用户明确要求的上限必须生效")
        eng.close()

    def test_nonpositive_treated_as_unlimited(self):
        eng = make_eng(self.tmp)
        engine = Engine(eng, router=None, registry=build_registry(), max_total_steps=0)
        self.assertEqual(engine.max_total_steps, UNLIMITED_BUDGET,
                         "0/负数视为'未设限'，不得钳死引擎")
        eng.close()


class _ProbeAdapter(ToolAdapter):
    """verify 探针专用 mock：返回固定 digest，由构造参数控制是否命中 expect。"""

    name = "mock-probe"
    description = "verify 探针 mock（测试用）"

    def __init__(self, summary="probe ok", data=None):
        self.probe_summary = summary
        self.probe_data = data
        self.calls = []

    def available(self) -> bool:
        return True

    def tool_schema(self) -> dict:
        return {"type": "object", "properties": {}}

    def run(self, args: dict, ctx: RunContext) -> ToolResult:
        self.calls.append(args)
        return ToolResult(summary=self.probe_summary, data=self.probe_data)


class TestVerifyProbe(unittest.TestCase):
    """BUG-17：done = worker 自报成功 + 引擎按条目 verify 探针机械复验。

    第七轮实验实录：T10"提权成功取得管理访问"、T6"已取得 /home/carlos/secret
    内容"双双 report-result 上报成功且有真实调用 → 引擎记 done → 平台权威
    读数 0/3 揭穿（activity 零管理访问/零文件读取证据，最终提交携带幻觉
    secret "poche"）。工具化上报解决"忘报"（BUG-11），没解决"误报"——证据
    锚定此前只是提示词约束。修复：规划者给里程碑条目附 verify 探针，引擎在
    记 done 前跑探针机械复验，探针不过 = blocked（fail-closed）。
    """

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    @staticmethod
    def _verify_item(expect_hit: bool) -> dict:
        """预置带 verify 探针的 T1 条目（探针命中与否由 expect 控制）。"""
        return {
            "item_id": "T1", "title": "提权取得管理访问", "depends_on": [],
            "status": "pending",
            "verify": {"tool": "mock-probe", "args": {"url": "/my-account"},
                       "expect": "PROBE_MAGIC" if expect_hit else "ADMIN_ACCESS"},
        }

    def test_verify_pass_confirm_done(self):
        """(a) 上报成功 + 真实调用 + 探针命中 expect → done，note 含 verify通过。"""
        eng = make_eng(self.tmp)
        probe = _ProbeAdapter(summary="PROBE_MAGIC 登录态特征命中",
                              data={"status": 200})
        Todolist(eng).replace([self._verify_item(expect_hit=True)])
        router = MockRouter([
            _plan(),                                        # 规划 1：T1 pending（verify 经 merge 透传）
            _tool_call(),                                   # D1 真实调用
            _report_call("c2", "成功", "提权成功取得管理访问"),
            _summary("T10 提权完成叙事"),
        ])
        engine = Engine(eng, router=router,
                        registry={**build_registry(), "mock-probe": probe},
                        n_workers=2)
        self.assertTrue(engine.run())
        items = _items(eng)
        self.assertEqual(items["T1"]["status"], "done")
        self.assertIn("verify通过", items["T1"]["note"] or "",
                      "探针结论进 note 供规划者看见")
        self.assertEqual(probe.calls, [{"url": "/my-account"}],
                         "探针必须按规格 args 真实调用工具")
        eng.close()

    def test_verify_matches_json_body_with_quotes(self):
        """(a2) HTTP 适配器 JSON 响应体：expect 带引号或不带引号都能命中。

        HTTP 适配器把响应体放在 data["body"] 字符串里；旧实现只对 json.dumps(data)
        做子串匹配，引号会被转义成 \\"，导致 expect='"correct":true' 永远匹配不上
        原始响应 {"correct":true}（本轮 BSCP 考场 T7 实录）。
        """
        eng = make_eng(self.tmp)
        probe = _ProbeAdapter(summary="POST /submitSolution -> 200 (16 chars)",
                              data={"status": 200, "body": '{"correct":true}'})
        engine = Engine(eng, router=None,
                        registry={**build_registry(), "mock-probe": probe})
        for expect in ('"correct":true', "correct:true"):
            item = {"item_id": "T1", "title": "提交答案", "verify": {
                "tool": "mock-probe", "args": {"x": 1}, "expect": expect}}
            ok, note = engine._run_verify(item)
            self.assertTrue(ok, f"expect={expect!r} 应命中原始响应体: {note}")
        eng.close()

    def test_narrative_success_fails_probe_is_blocked(self):
        """(b) 第七轮实锤场景：上报成功 + 真实调用但探针未命中 → blocked。

        叙事成功不再换 done——引擎机械复验揭穿自信叙事，blocked 后获得重派
        （两轮派发的自报成功路径都跑探针）。收尾规划轮的条目省略 note 键——
        merge 的默认值语义沿用 worker 写入的探针结论（终态 note 可取证）。
        """
        plan_keep_note = {"content": json.dumps({
            "todolist": [{"item_id": "T1", "title": "提权取得管理访问",
                          "depends_on": [], "status": "blocked"}], "spawn": []}),
            "tool_calls": []}
        eng = make_eng(self.tmp)
        probe = _ProbeAdapter(summary="probe ok: 未观察到管理访问证据", data={})
        Todolist(eng).replace([self._verify_item(expect_hit=False)])
        router = MockRouter([
            _plan(),                                        # 规划 1：派 D1
            _tool_call(),                                   # D1 真实调用
            _report_call("c2", "成功", "提权成功取得管理访问"),
            _summary("T10 提权完成叙事"),
            _plan("blocked"),                               # 规划 2：无 ready → 重臂 T1
            _plan(),                                        # 规划 3：重派 D2
            _tool_call("c4"),                               # D2 真实调用
            _report_call("c5", "成功", "再次提权成功"),
            _summary("D2 同样叙事成功"),
            plan_keep_note,                                 # 规划 4：重派预算耗尽 → 收束
        ])
        engine = Engine(eng, router=router,
                        registry={**build_registry(), "mock-probe": probe},
                        n_workers=2)
        self.assertFalse(engine.run())
        items = _items(eng)
        self.assertEqual(items["T1"]["status"], "blocked",
                         "探针未命中期望特征——叙事成功不得换 done（fail-closed）")
        self.assertIn("verify未过", items["T1"]["note"] or "",
                      "探针结论放 note 前部，截断后仍可见")
        self.assertEqual(len(probe.calls), 2, "两次派发的自报成功路径都应跑探针")
        eng.close()

    def test_no_verify_keeps_old_semantics(self):
        """(c) 无 verify 字段的条目：上报成功 → done（侦察类语义完全不变）。"""
        eng = make_eng(self.tmp)
        router = MockRouter([
            _plan(),                                        # 规划 1：T1 无 verify
            _tool_call(),                                   # 真实调用
            _report_call("c2", "成功", "侦察完成：确认无注册入口"),
            _summary("侦察完成总结"),
        ])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        self.assertTrue(engine.run())
        items = _items(eng)
        self.assertEqual(items["T1"]["status"], "done",
                         "verify 是可选字段：无探针条目行为与修复前一致")
        self.assertIsNone(items["T1"]["verify"])
        eng.close()

    def test_verify_unavailable_tool_fails_closed(self):
        """(d) verify.tool 指向不存在适配器 → blocked（工具不可用 fail-closed）。"""
        plan_keep_note = {"content": json.dumps({
            "todolist": [{"item_id": "T1", "title": "读取 /home/carlos/secret",
                          "depends_on": [], "status": "blocked"}], "spawn": []}),
            "tool_calls": []}
        eng = make_eng(self.tmp)
        Todolist(eng).replace([{
            "item_id": "T1", "title": "读取 /home/carlos/secret", "depends_on": [],
            "status": "pending",
            "verify": {"tool": "nonexistent-probe", "args": {},
                       "expect": "SECRET_CONTENT"}}])
        router = MockRouter([
            _plan(),                                        # 规划 1：派 D1
            _tool_call(),                                   # D1 真实调用
            _report_call("c2", "成功", "已取得文件内容"),
            _summary("T6 叙事：文件内容已到手"),
            _plan("blocked"),                               # 规划 2：重臂
            _plan(),                                        # 规划 3：重派 D2
            _tool_call("c4"),                               # D2 真实调用
            _report_call("c5", "成功", "再次读取成功"),
            _summary("D2 叙事"),
            plan_keep_note,                                 # 规划 4：预算耗尽收束
        ])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        self.assertFalse(engine.run())
        items = _items(eng)
        self.assertEqual(items["T1"]["status"], "blocked",
                         "探针工具不可用必须 fail-closed，不得默认通过")
        self.assertIn("不可用", items["T1"]["note"] or "")
        eng.close()

    def test_verify_roundtrip_and_mark_preserves(self):
        """(e) 存储回环：verify dict 写读相等；mark 改 status 不丢 verify 列。"""
        eng = make_eng(self.tmp)
        todo = Todolist(eng)
        verify = {"tool": "mock-probe", "args": {"url": "/my-account"},
                  "expect": "登录态特征"}
        todo.replace([{"item_id": "T1", "title": "提权", "depends_on": [],
                       "status": "pending", "verify": verify}])
        items = todo.items()
        self.assertEqual(items[0]["verify"], verify, "verify dict 写读往返相等")
        todo.mark("T1", "done", note="完成")
        items = todo.items()
        self.assertEqual(items[0]["status"], "done")
        self.assertEqual(items[0]["verify"], verify,
                         "mark 只写 status/note/intent_id——verify 列天然保留")
        # 无 verify 的条目读回 None（可选字段语义）
        todo.replace([{"item_id": "T2", "title": "侦察", "depends_on": [],
                       "status": "pending"}])
        by_id = {i["item_id"]: i for i in todo.items()}
        self.assertIsNone(by_id["T2"]["verify"])
        eng.close()

    def test_old_db_migrates_verify_column(self):
        """老库防御迁移：无 verify 列的既有 state.db 重开 → ALTER 补列可用。"""
        import sqlite3
        from pathlib import Path

        db_path = Path(tempfile.mkdtemp()) / "old.db"
        conn = sqlite3.connect(db_path)
        conn.executescript(
            "CREATE TABLE todolist ("
            "item_id TEXT PRIMARY KEY, title TEXT NOT NULL, depends_on TEXT, "
            "status TEXT NOT NULL DEFAULT 'pending', intent_id TEXT, note TEXT)")
        conn.execute(
            "INSERT INTO todolist VALUES ('T1', 't', '[]', 'pending', NULL, 'n')")
        conn.commit()
        conn.close()
        db = StateDB(db_path)
        rows = db.load_todolist()
        self.assertEqual(rows[0]["verify"], None, "老库行迁移后 verify 读为 NULL")
        db.sync_todolist([{"item_id": "T1", "title": "t", "depends_on": [],
                           "status": "done",
                           "verify": {"tool": "x", "args": {}, "expect": "y"}}])
        self.assertEqual(db.load_todolist()[0]["verify"],
                         {"tool": "x", "args": {}, "expect": "y"},
                         "迁移后的 verify 列可写可读")
        db.close()


# ---------------------------------------------------------------------------
# R7-A 批次：ARTEX 四机制移植——worker transcript 持久化 / 意图三态制 /
# settlement 收尾轮 / model_error 自动重跑 / WriteCounts 零写回信号 / 空转 nudge
# ---------------------------------------------------------------------------


class _SnapshotRouter:
    """规划/worker 脚本回放 + 取证快照（R7-A 测试共用）。

    规划调用（tools=None）时快照 T1 todolist 条目（终态分流/blocked_reason 的
    取证窗口在规划 merge 覆写之前）；worker 调用时快照完整 messages 与当时
    的 T1 transcript（Resume 续作取证）。worker 脚本条目为 None → 抛供应商
    连接重置（infra 路径）。
    """

    def __init__(self, eng, plan_script, worker_script, item_id="T1"):
        self.eng = eng
        self.plan_script = list(plan_script)
        self.worker_script = list(worker_script)
        self.item_id = item_id
        self.plan_items = []     # 每次规划调用时的 T1 条目快照（merge 前）
        self.worker_views = []   # 每次 worker 调用时的 (transcript, messages)

    def chat(self, role, messages, tools=None, timeout=None):
        if tools is None:
            items = {i["item_id"]: i for i in Todolist(self.eng).items()}
            self.plan_items.append(items.get(self.item_id))
            return self.plan_script.pop(0)
        self.worker_views.append((
            self.eng.db.load_worker_transcript(self.item_id),
            [dict(m) for m in messages],
        ))
        action = self.worker_script.pop(0)
        if action is None:
            raise ConnectionError("Remote end closed connection without response")
        return action


class TestWorkerTranscriptStorage(unittest.TestCase):
    """R7-A 机制 1（storage 层）：transcript 落盘——过滤 system / 上限 100 / 坏值防御。"""

    def setUp(self):
        from pathlib import Path

        self.db = StateDB(Path(tempfile.mkdtemp()) / "transcript.db")

    def tearDown(self):
        self.db.close()

    def test_roundtrip_filters_system_and_caps_100(self):
        msgs = ([{"role": "system", "content": "system 每次 run 重建，不存"}]
                + [{"role": "user", "content": "u0"}]
                + [{"role": "assistant", "content": f"m{i}"} for i in range(150)])
        self.db.save_worker_transcript("T1", msgs)
        loaded = self.db.load_worker_transcript("T1")
        self.assertEqual(len(loaded), 100, "超过上限只保留最近 100 条")
        self.assertEqual(loaded[0], {"role": "assistant", "content": "m50"},
                         "最旧的消息被淘汰，头部 system 与早于上限的历史不落盘")
        self.assertNotIn("system", [m["role"] for m in loaded])

    def test_delete_and_missing_return_none(self):
        self.assertIsNone(self.db.load_worker_transcript("T9"), "无行返回 None")
        self.db.save_worker_transcript("T9", [{"role": "user", "content": "x"}])
        self.db.delete_worker_transcript("T9")
        self.assertIsNone(self.db.load_worker_transcript("T9"),
                          "done 结清后读取为 None")

    def test_corrupted_value_returns_none(self):
        self.db.conn.execute(
            "INSERT OR REPLACE INTO worker_transcripts (item_id, messages, updated_ts) "
            "VALUES ('T9', 'not-json', 'x')")
        self.db.conn.commit()
        self.assertIsNone(self.db.load_worker_transcript("T9"), "坏值返回 None")
        self.db.conn.execute(
            "INSERT OR REPLACE INTO worker_transcripts (item_id, messages, updated_ts) "
            "VALUES ('T8', '{\"k\": 1}', 'x')")
        self.db.conn.commit()
        self.assertIsNone(self.db.load_worker_transcript("T8"),
                          "非 list 值同样返回 None")


class TestTranscriptResume(unittest.TestCase):
    """R7-A 机制 1：失败 transcript 落盘 → 重臂二派 Resume + "继续执行。"；
    done 即结清删除。ARTEX worker.go:497-516（Resume）语义。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_failure_persists_then_resumes_with_history(self):
        """(a) worker 诚实失败 → transcript 已存 → 二派 messages 含历史 + 继续执行。"""
        eng = make_eng(self.tmp)
        router = _SnapshotRouter(eng, plan_script=[
            _plan(),            # 规划 1：派 D1
            _plan("blocked"),   # 规划 2：无 ready → 重臂 T1
            _plan(),            # 规划 3：重派 D2
            _plan("done"),      # 备用收束轮
        ], worker_script=[
            _tool_call("c1"),                      # D1 真实调用
            _summary("尝试被拒\n[RESULT: 失败]"),   # D1 诚实失败 → blocked
            _tool_call("c3"),                      # D2 真实调用（续作）
            _report_call("c4", "成功", "重派后完成"),
            _summary("第二次完成"),
        ])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        self.assertTrue(engine.run())
        # D1 开局：无历史，开场白为"开始执行意图"
        t0, m0 = router.worker_views[0]
        self.assertIsNone(t0)
        self.assertTrue(m0[-1]["content"].startswith("开始执行意图"))
        # D2 开局（worker_views[2]）：transcript 已落盘（D1 失败即存），
        # 引擎注入的本轮开场 user 消息 =="继续执行。"，且历史含前轮工具调用记录
        prior, m2 = router.worker_views[2]
        self.assertIsNotNone(prior, "失败后 transcript 必须已落盘（重臂前可见）")
        self.assertEqual(m2[-1], {"role": "user", "content": "继续执行。"},
                         "Resume 的开场 user 消息必须是'继续执行。'（替代开始执行意图）")
        self.assertTrue(any(m["role"] == "assistant" and m.get("tool_calls")
                            for m in m2),
                        "续作 messages 必须携带前轮工具调用记录")
        self.assertTrue(any(m["role"] == "tool" for m in m2),
                        "前轮工具结果必须在历史中")
        self.assertGreater(len(prior), 0)
        eng.close()

    def test_done_settles_transcript(self):
        """(b) done 后 transcript 删除——成功即结清，重派只发生在失败/exhausted 上。"""
        eng = make_eng(self.tmp)
        router = _SnapshotRouter(eng, plan_script=[
            _plan(),
            _plan("done"),
        ], worker_script=[
            _tool_call("c1"),
            _report_call("c2", "成功", "侦察完成"),
            _summary("完成"),
        ])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        self.assertTrue(engine.run())
        self.assertIsNone(eng.db.load_worker_transcript("T1"),
                          "done 的意图 transcript 必须删除")
        eng.close()


class TestIntentTrichotomy(unittest.TestCase):
    """R7-A 机制 2：终态三态制 done/exhausted/blocked + blocked_reason 子类。

    ARTEX engine.go:1130-1153：撞步数 ≠ 完成。steps 耗尽 → exhausted（探了
    没做完，可接进度续派）；blocked 带子类（infra/verify_failed/tactical）。
    """

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    @staticmethod
    def _exhaust_script():
        """12 步工具调用耗尽 + 收尾轮上报失败（D1）；重派后成功（D2）。"""
        plan_script = [
            _plan(),               # 规划 1：派 D1
            _plan("exhausted"),    # 规划 2：回显 exhausted → 重臂
            _plan(),               # 规划 3：重派 D2
            _plan("done"),         # 收束
        ]
        worker_script = (
            [_tool_call(f"c{i}") for i in range(PER_INTENT_STEPS)]  # 步数耗尽
            + [_report_call("r1", "失败", "预算内未完成")]            # 收尾轮上报
            + [_tool_call("d1"),                                    # D2 续作
               _report_call("d2", "成功", "接进度完成"),
               _summary("第二次完成")])
        return plan_script, worker_script

    def test_steps_exhausted_marks_exhausted(self):
        """(a) 12 步耗尽未自然收尾 → exhausted（不是 blocked）。"""
        eng = make_eng(self.tmp)
        plan_script, worker_script = self._exhaust_script()
        router = _SnapshotRouter(eng, plan_script, worker_script)
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        self.assertTrue(engine.run())
        d1_item = router.plan_items[1]  # D1 结束后的规划快照（merge 覆写前）
        self.assertEqual(d1_item["status"], "exhausted",
                         "步数耗尽未收尾是 exhausted——探了没做完 ≠ 执行出错")
        intents = _intents(eng)
        self.assertEqual(intents[0]["status"], "exhausted",
                         "意图节点同步落 exhausted 终态")
        items = _items(eng)
        self.assertEqual(items["T1"]["status"], "done", "重派成功后终态 done")
        eng.close()

    def test_exhausted_item_rearms(self):
        """(e) exhausted 项与 blocked 同预算同守卫参与重臂（ARTEX ReopenIntent）。"""
        eng = make_eng(self.tmp)
        plan_script, worker_script = self._exhaust_script()
        router = _SnapshotRouter(eng, plan_script, worker_script)
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        self.assertTrue(engine.run())
        self.assertEqual(engine._spawn_counts.get("T1"), 2,
                         "exhausted 项应被重臂并再次派发")
        intents = _intents(eng)
        self.assertEqual(len(intents), 2, "恰好两次派发：exhausted 一次 + 续派成功一次")
        self.assertEqual(intents[1]["status"], "done")
        eng.close()

    def test_honest_failure_is_blocked_tactical(self):
        """(b) 诚实报失败 → blocked + blocked_reason=tactical（db 直查）。"""
        eng = make_eng(self.tmp)
        router = _SnapshotRouter(eng, plan_script=[
            _plan(),
            _plan("blocked"),
            _plan(),
            _plan("blocked"),   # 重派预算耗尽 → 收束
        ], worker_script=[
            _tool_call("c1"),
            _summary("尝试被拒\n[RESULT: 失败]"),
            _tool_call("c2"),
            _summary("重派仍被拒\n[RESULT: 失败]"),
        ])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        self.assertFalse(engine.run())
        items = _items(eng)
        self.assertEqual(items["T1"]["status"], "blocked",
                         "诚实失败的既有断言保持：仍是 blocked")
        self.assertEqual(items["T1"]["blocked_reason"], "tactical")
        eng.close()

    def test_verify_fail_is_blocked_verify_failed(self):
        """(c) 上报成功但探针未过 → blocked + blocked_reason=verify_failed。"""
        eng = make_eng(self.tmp)
        probe = _ProbeAdapter(summary="probe ok: 未观察到管理访问证据", data={})
        Todolist(eng).replace([{
            "item_id": "T1", "title": "提权取得管理访问", "depends_on": [],
            "status": "pending",
            "verify": {"tool": "mock-probe", "args": {"url": "/my-account"},
                       "expect": "ADMIN_ACCESS"}}])
        plan_keep_note = {"content": json.dumps({
            "todolist": [{"item_id": "T1", "title": "提权取得管理访问",
                          "depends_on": [], "status": "blocked"}], "spawn": []}),
            "tool_calls": []}
        router = _SnapshotRouter(eng, plan_script=[
            _plan(),              # 规划 1：派 D1
            _plan("blocked"),     # 规划 2：重臂
            _plan(),              # 规划 3：重派 D2
            plan_keep_note,       # 规划 4：预算耗尽收束
        ], worker_script=[
            _tool_call("c1"),
            _report_call("c2", "成功", "提权成功取得管理访问"),
            _summary("叙事成功"),
            _tool_call("c4"),
            _report_call("c5", "成功", "再次提权成功"),
            _summary("D2 同样叙事成功"),
        ])
        engine = Engine(eng, router=router,
                        registry={**build_registry(), "mock-probe": probe},
                        n_workers=2)
        self.assertFalse(engine.run())
        items = _items(eng)
        self.assertEqual(items["T1"]["status"], "blocked")
        self.assertEqual(items["T1"]["blocked_reason"], "verify_failed",
                         "探针未过的 blocked 必须带 verify_failed 子类")
        eng.close()

    def test_infra_exception_is_blocked_infra(self):
        """(d) infra 异常 → blocked + blocked_reason=infra（重跑额度耗尽后落态）。"""
        eng = make_eng(self.tmp)
        router = _SnapshotRouter(eng, plan_script=[
            _infra_plan("pending"),
            _infra_plan("blocked", _INFRA_NOTE),   # D1 落态后快照取证
            _infra_plan("pending", _INFRA_NOTE),
            _infra_plan("done"),
        ], worker_script=[
            None, None, None, None, None, None,   # D1：原始 + 2 次 model_error 重跑
            _tool_call("c1"),                      # D2：重臂后成功
            _report_call("c2", "成功", "供应商恢复"),
            _summary("完成"),
        ])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        with mock.patch("time.sleep"):
            self.assertTrue(engine.run())
        d1_item = router.plan_items[1]
        self.assertEqual(d1_item["status"], "blocked")
        self.assertEqual(d1_item["blocked_reason"], "infra",
                         "LLM 供应商/网络异常的 blocked 必须带 infra 子类")
        self.assertIn("INFRA-FAIL", d1_item["note"] or "")
        eng.close()


class TestSettlement(unittest.TestCase):
    """R7-A 机制 3：settlement 收尾轮（ARTEX wrapup.go:94-100）——步数耗尽
    注入收尾词强制写回，收尾轮的 report-result 上报参与判定。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_settlement_report_makes_done(self):
        """12 步耗尽 → 收尾轮上报成功 → 终态 done（撞步数 ≠ 必失败）。"""
        eng = make_eng(self.tmp)
        router = MockRouter([
            _plan(),
            *[_tool_call(f"c{i}") for i in range(PER_INTENT_STEPS)],  # 步数耗尽
            _report_call("r1", "成功", "收尾轮把已识别结论上报"),      # 收尾轮 1
            _plan("done"),
        ])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        self.assertTrue(engine.run())
        items = _items(eng)
        self.assertEqual(items["T1"]["status"], "done",
                         "收尾轮的 report-result 上报参与判定")
        reports = [a for a in eng.db.load_activity() if a["tool"] == "report-result"]
        self.assertEqual(len(reports), 1, "收尾轮的上报落一条过程记录")
        # 收尾词注入取证：MockRouter 记录的是同一 list 的活引用（worker 循环
        # 原地 append），按对象去重后取最长快照定位收尾提示的位置
        unique_lists = []
        seen = set()
        for r, msgs in router.calls:
            if id(msgs) not in seen:
                seen.add(id(msgs))
                unique_lists.append(msgs)
        worker_msgs = max(unique_lists, key=len)
        idx = next((i for i, m in enumerate(worker_msgs)
                    if str(m.get("content", "")).startswith("【预算收尾】")), None)
        self.assertIsNotNone(idx, "步数耗尽后必须注入收尾词")
        self.assertEqual(worker_msgs[idx]["role"], "user")
        self.assertIn("report-result", worker_msgs[idx]["content"])
        # 收尾词紧跟第 12 轮工具回合之后（12 个 assistant 回合全为工具调用），
        # 其后才是收尾轮的上报回包
        assistants_before = sum(1 for m in worker_msgs[:idx]
                                if m.get("role") == "assistant")
        self.assertEqual(assistants_before, PER_INTENT_STEPS,
                         "收尾词在 12 轮工具回合耗尽后注入（未自然收尾才收尾）")
        self.assertEqual(worker_msgs[idx - 1]["role"], "tool",
                         "收尾词前一条是末轮工具回包")
        eng.close()


class TestModelErrorRerun(unittest.TestCase):
    """R7-A 机制 4：model_error ≠ 任务失败——infra 异常原地重跑（ARTEX
    engine.go:1027-1045），transcript 保证续作不重头，重跑不建新意图节点。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_infra_error_reruns_in_place(self):
        eng = make_eng(self.tmp)
        router = _SnapshotRouter(eng, plan_script=[
            _plan(),
            _plan("done"),
        ], worker_script=[
            None, None,                 # 首次执行：_chat_with_retry 二连死
            _tool_call("c1"),            # 原地重跑：transcript 续作
            _report_call("c2", "成功", "重跑后完成"),
            _summary("完成"),
        ])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        with mock.patch("time.sleep") as sleep_mock:
            self.assertTrue(engine.run())
        sleep_mock.assert_called_with(MODEL_ERROR_BACKOFF)
        # 自动重跑不建新意图节点：同一意图恰好一个节点、一次派发
        intents = _intents(eng)
        self.assertEqual(len(intents), 1, "重跑是原地续作，不得建新意图节点")
        self.assertEqual(intents[0]["status"], "done")
        self.assertEqual(engine._model_error_retries.get("T1"), 1)
        items = _items(eng)
        self.assertEqual(items["T1"]["status"], "done")
        # 重跑从 transcript 续作：重跑首轮的引擎注入消息是"继续执行。"
        _, rerun_messages = router.worker_views[2]
        self.assertEqual(rerun_messages[-1], {"role": "user", "content": "继续执行。"})
        self.assertFalse(router.worker_script, "worker 脚本恰好耗尽")
        eng.close()

    def test_rerun_budget_bounded_at_two(self):
        """重跑上限 2：第三次 infra 异常直接落 blocked+infra，不再原地重试。"""
        eng = make_eng(self.tmp)
        router = _SnapshotRouter(eng, plan_script=[
            _infra_plan("pending"),
            _infra_plan("blocked", _INFRA_NOTE),
            _infra_plan("done"),
        ], worker_script=[
            None, None, None, None, None, None,   # 原始 + 2 次重跑，各二连死
            _tool_call("c1"),                      # 重臂重派后成功
            _report_call("c2", "成功", "供应商恢复"),
            _summary("完成"),
        ])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        with mock.patch("time.sleep") as sleep_mock:
            self.assertTrue(engine.run())
        self.assertEqual(sleep_mock.call_count, MODEL_ERROR_RETRIES,
                         "恰好原地重跑 MODEL_ERROR_RETRIES 次")
        self.assertEqual(engine._model_error_retries.get("T1"), MODEL_ERROR_RETRIES)
        intents = _intents(eng)
        self.assertEqual(len(intents), 2,
                         "重臂后的重派是新节点：原地重跑后重臂兜底各算一次")
        self.assertEqual(intents[0]["status"], "blocked")
        self.assertEqual(intents[1]["status"], "done")
        eng.close()


class TestWriteCounts(unittest.TestCase):
    """R7-A 机制 5：WriteCounts 写回信号（ARTEX tools.go:139-161）——
    差值进终态 note，零写回对规划者可见。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_positive_write_count_in_note(self):
        eng = make_eng(self.tmp)
        router = MockRouter([
            _plan(),
            _tool_call(cid="c1", name="mock-findings"),   # 产出 1 条 finding
            _report_call("c2", "成功", "产出 1 条 verified finding"),
            _summary("完成"),
            _plan("done"),
        ])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        self.assertTrue(engine.run())
        items = _items(eng)
        self.assertIn("写回 findings=+1", items["T1"]["note"] or "",
                      "产出 1 条 finding → note 带 findings=+1")
        eng.close()

    def test_zero_write_count_in_note(self):
        eng = make_eng(self.tmp)
        router = MockRouter([
            _plan(),
            _tool_call(cid="c1", name="mock-subfinder"),  # 侦察，零 finding
            _report_call("c2", "成功", "确认无注册入口"),
            _summary("完成"),
            _plan("done"),
        ])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        self.assertTrue(engine.run())
        items = _items(eng)
        self.assertIn("写回 findings=+0（探了但零写回）", items["T1"]["note"] or "",
                      "零写回必须在 note 里显式标注（探了但零写回）")
        eng.close()


class TestEmptyTurnNudge(unittest.TestCase):
    """R7-A 机制 6：空转回合 nudge（ARTEX engine.go:552-619）——无正文无
    工具的回合注入续跑指令，每意图限 2 次，超限按失败收场。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    @staticmethod
    def _nudge_count(eng):
        """统计注入的 nudge 次数（以 activity 里"空转回合"trace 为权威——
        续作 transcript 会把上一轮的 nudge 消息带进历史，按消息计数会重复）。"""
        return sum(1 for a in eng.db.load_activity()
                   if str(a["result_digest"]).startswith("空转回合"))

    def test_nudged_then_completes(self):
        """首两回空响应 → nudge ×2 → 正常收尾 → done。"""
        eng = make_eng(self.tmp)
        router = MockRouter([
            _plan(),
            {"content": "", "tool_calls": []},   # 空转 1 → nudge
            {"content": "", "tool_calls": []},   # 空转 2 → nudge（上限）
            _tool_call("c1"),                    # nudge 后动手
            _report_call("c2", "成功", "侦察完成"),
            _summary("完成"),
            _plan("done"),
        ])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        self.assertTrue(engine.run())
        items = _items(eng)
        self.assertEqual(items["T1"]["status"], "done",
                         "空转被 nudge 拉回后正常完成的意图应记 done")
        self.assertEqual(self._nudge_count(eng), 2,
                         "恰好注入 2 次 nudge（每意图上限）")
        eng.close()

    def test_over_limit_breaks_as_failure(self):
        """连续 3 次空响应 → 超限 break → 按失败处理（blocked）。"""
        eng = make_eng(self.tmp)
        router = MockRouter([
            _plan(),
            {"content": "", "tool_calls": []},   # nudge 1
            {"content": "", "tool_calls": []},   # nudge 2
            {"content": "", "tool_calls": []},   # 超限 → break → 失败
            _plan("blocked"),                    # 重臂
            _plan(),                             # 重派 D2
            {"content": "", "tool_calls": []},   # D2 空转 1
            {"content": "", "tool_calls": []},   # D2 空转 2
            {"content": "", "tool_calls": []},   # D2 超限 break
            _plan("blocked"),                    # 预算耗尽收束
        ])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        self.assertFalse(engine.run())
        items = _items(eng)
        self.assertEqual(items["T1"]["status"], "blocked",
                         "超限空转按失败处理 → blocked")
        self.assertEqual(items["T1"]["blocked_reason"], "tactical")
        self.assertEqual(self._nudge_count(eng), 4,
                         "每意图执行限 2 次：D1/D2 各 2 次，跨派发计数重置")
        eng.close()


class TestBlockedReasonStorage(unittest.TestCase):
    """R7-A 机制 2（storage 层）：blocked_reason 列生命周期与老库迁移。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_reason_lifecycle(self):
        """写入 → pending 翻页清除 → 无参重标保留（预算耗尽标注不抹子类）。"""
        eng = make_eng(self.tmp)
        todo = Todolist(eng)
        todo.replace([{"item_id": "T1", "title": "t", "depends_on": [],
                       "status": "pending"}])
        todo.mark("T1", "blocked", note="失败", blocked_reason="tactical")
        item = todo.items()[0]
        self.assertEqual(item["blocked_reason"], "tactical")
        todo.mark("T1", "pending", note="重臂翻页")
        self.assertIsNone(todo.items()[0]["blocked_reason"],
                          "翻回 pending 必须清空 reason（不携带上一轮失败原因）")
        todo.mark("T1", "done", note="完成")
        self.assertIsNone(todo.items()[0]["blocked_reason"])
        todo.mark("T1", "blocked", note="再失败", blocked_reason="infra")
        todo.mark("T1", "blocked", note="重派预算耗尽")
        self.assertEqual(todo.items()[0]["blocked_reason"], "infra",
                         "不带 reason 的重标（预算耗尽标注）保留既有子类")
        self.assertIn("重派预算耗尽", todo.items()[0]["note"])
        eng.close()

    def test_sync_preserves_reason(self):
        """sync（规划 merge 全表重写）透传 blocked_reason——子类跨规划轮存活。"""
        eng = make_eng(self.tmp)
        todo = Todolist(eng)
        todo.replace([{"item_id": "T1", "title": "t", "depends_on": [],
                       "status": "pending"}])
        todo.mark("T1", "blocked", note="x", blocked_reason="verify_failed")
        items = todo.items()
        self.assertEqual(items[0]["blocked_reason"], "verify_failed")
        todo.replace([{**items[0], "note": "merge 后"}])  # 模拟 merge 透传
        self.assertEqual(todo.items()[0]["blocked_reason"], "verify_failed")
        eng.close()

    def test_old_db_migrates_blocked_reason(self):
        """老库防御迁移：无 blocked_reason 列的既有 state.db 重开 → ALTER 补列可用。"""
        import sqlite3
        from pathlib import Path

        db_path = Path(self.tmp) / "old.db"
        conn = sqlite3.connect(db_path)
        conn.executescript(
            "CREATE TABLE todolist ("
            "item_id TEXT PRIMARY KEY, title TEXT NOT NULL, depends_on TEXT, "
            "status TEXT NOT NULL DEFAULT 'pending', intent_id TEXT, note TEXT, "
            "verify TEXT)")
        conn.execute(
            "INSERT INTO todolist VALUES ('T1', 't', '[]', 'pending', NULL, 'n', NULL)")
        conn.commit()
        conn.close()
        db = StateDB(db_path)
        self.assertIsNone(db.load_todolist()[0]["blocked_reason"],
                          "老库行迁移后 blocked_reason 读为 NULL")
        db.mark_todolist_item("T1", "blocked", note="x", blocked_reason="infra")
        self.assertEqual(db.load_todolist()[0]["blocked_reason"], "infra",
                         "迁移后的 blocked_reason 列可写可读")
        db.close()


class TestPlatformDenyFraming(unittest.TestCase):
    """R7-C 拦截话术框架（ARTEX guard.go:126-141）：平台管控话术防 WAF 误读。"""

    def test_platform_deny_contains_framing(self):
        out = Engine._platform_deny("规则门拒绝: 删除类接口")
        self.assertIn("平台管控", out)
        self.assertIn("非目标防御", out)
        self.assertIn("不要试图绕过", out, "必须明示不绕过——防 agent 把平台拦截当目标 WAF 硬闯")
        self.assertIn("规则门拒绝", out, "原始原因保留")


class TestG5Attribution(unittest.TestCase):
    """R7-C 目标侧失败归因（ARTEX guard.go:143-163）：拦截类失败给换路提示。"""

    def test_waf_classified(self):
        out = Engine._g5_attribution("HTTP 403 with Cloudflare WAF challenge")
        self.assertIn("WAF", out["attribution"])
        self.assertIn("换路径", out["attribution"])

    def test_rate_limit_classified(self):
        out = Engine._g5_attribution("429 Too Many Requests")
        self.assertIn("限流", out["attribution"])

    def test_clean_result_no_attribution(self):
        self.assertEqual(Engine._g5_attribution("200 OK normal page"), {},
                         "干净结果不带归因，避免噪声")


class TestPlannerToolCatalog(unittest.TestCase):
    """BUG-19：工具箱清单必须进规划者提示词——新武器否则不被规划层采纳。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_tool_catalog_in_planner_prompt(self):
        eng = make_eng(self.tmp)
        router = MockRouter([_plan(), _plan("done")])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        engine.run()
        planner_users = [m["content"] for role, msgs in router.calls if role == "decide"
                         for m in msgs if m.get("role") == "user"]
        self.assertTrue(any("可用工具箱" in u for u in planner_users),
                        "规划者提示词应包含工具箱清单")
        self.assertTrue(any("mock-subfinder" in u for u in planner_users),
                        "清单应含注册表内的适配器名")
        eng.close()


# ---------------------------------------------------------------------------
# C 批次：工具结果结构合法截断 / 僵尸 running 意图回收 / 预算可配与并发安全
# ---------------------------------------------------------------------------


class TestToolResultTruncation(unittest.TestCase):
    """C1：超长工具结果必须返回合法 JSON（旧实现切 JSON 中间，worker 解析必败）。"""

    def test_short_payload_roundtrip(self):
        payload = {"summary": "ok", "data": {"a": 1}, "evidence": "ev/1.txt"}
        out = tool_content_json(payload)
        self.assertEqual(json.loads(out), payload)
        self.assertEqual(out, json.dumps(payload, ensure_ascii=False, default=str))

    def test_default_limit_is_configurable_constant(self):
        if "CAMTY_TOOL_RESULT_LIMIT" not in os.environ:
            self.assertEqual(TOOL_RESULT_LIMIT, 16000,
                             "默认截断上限应提升到 16000 并可由 CAMTY_TOOL_RESULT_LIMIT 配置")

    def test_overlong_payload_shrinks_to_valid_json(self):
        payload = {
            "summary": "x" * 50000,
            "evidence": "ev/big.txt",
            "data": {"html": "<div>" * 10000, "items": ["y" * 5000] * 100},
        }
        out = tool_content_json(payload, limit=4000)
        self.assertLessEqual(len(out), 4000, "输出长度必须受控")
        parsed = json.loads(out)
        self.assertIsInstance(parsed, dict)
        self.assertEqual(parsed.get("evidence"), "ev/big.txt",
                         "evidence 路径保留，提示 worker 用 evidence-read 读全文")
        self.assertIn("evidence-read", out)
        self.assertIn("truncated", out)

    def test_envelope_when_shrink_still_over_limit(self):
        payload = {"summary": "s" * 5000, "evidence": "ev/e.txt",
                   "data": {"k": "v" * 5000}}
        out = tool_content_json(payload, limit=400)
        self.assertLessEqual(len(out), 400)
        parsed = json.loads(out)
        self.assertTrue(parsed["_truncated"], "收缩后仍超限必须返回带 _truncated 标记的信封")
        self.assertEqual(parsed["original_chars"],
                         len(json.dumps(payload, ensure_ascii=False, default=str)))
        self.assertEqual(parsed["evidence"], "ev/e.txt")
        self.assertIn("summary", parsed)
        self.assertIn("preview", parsed)

    def test_tiny_limit_still_valid_json(self):
        out = tool_content_json({"summary": "z" * 100}, limit=30)
        parsed = json.loads(out)
        self.assertTrue(parsed["_truncated"])

    def test_8000_char_text_not_second_truncated(self):
        payload = {
            "summary": "读取 big.txt 字符 0-8000/20000",
            "data": {"path": "ev/big.txt", "text": "A" * 8000,
                     "offset": 0, "limit": 8000},
            "evidence": "ev/big.txt",
        }
        out = tool_content_json(payload)
        parsed = json.loads(out)
        self.assertEqual(len(parsed["data"]["text"]), 8000)
        self.assertNotIn("_truncated", parsed,
                         "evidence-read 默认 8000 正文必须原样返回")

    def test_over_16000_payload_still_valid_json(self):
        payload = {
            "summary": "s",
            "data": {"a": "A" * 9000, "b": "B" * 9000, "c": "C" * 9000},
            "evidence": "ev/huge.txt",
        }
        out = tool_content_json(payload)
        self.assertLessEqual(len(out), TOOL_RESULT_LIMIT)
        parsed = json.loads(out)
        self.assertIsInstance(parsed, dict)
        self.assertTrue(parsed.get("_truncated"))


class TestReclaimRunningIntents(unittest.TestCase):
    """C2：启动回收僵尸 running 意图回 pending，可被 _drain_workers 重新认领。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_reclaim_running_returns_pending(self):
        eng = make_eng(self.tmp)
        graph = ExplorationGraph(eng)
        node_id = graph.add_node("intent", "僵尸意图")
        graph.set_status(node_id, "running")
        self.assertEqual(graph.reclaim_running(), 1)
        self.assertEqual([n["node_id"] for n in graph.intents_pending()],
                         [node_id], "回收后同实例缓存必须刷新为 pending")
        reloaded = ExplorationGraph(eng)
        nodes = {n["node_id"]: n for n in reloaded.graph()["nodes"]}
        self.assertEqual(nodes[node_id]["status"], "pending")
        self.assertEqual(reloaded.reclaim_running(), 0, "无 running 节点时返回 0")
        eng.close()

    def test_engine_run_reclaims_and_executes(self):
        eng = make_eng(self.tmp)
        graph = ExplorationGraph(eng)
        node_id = graph.add_node(
            "intent", "僵尸意图",
            payload={"item_id": "T1", "title": "僵尸意图", "note": ""})
        graph.set_status(node_id, "running")
        Todolist(eng).replace([{
            "item_id": "T1", "title": "僵尸意图", "depends_on": [],
            "status": "pending", "intent_id": node_id}])
        router = MockRouter([
            _plan(),                                  # 规划 1：T1 已有 intent_id → 不重派
            _tool_call("c1"),                         # 回收后的意图被 worker 认领执行
            _report_call("c2", "成功", "回收后完成"),
            _summary("完成"),
            _plan("done"),                            # 备用收束轮
        ])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertTrue(engine.run())
        self.assertIn("回收 1 个遗留 running 意图", buf.getvalue())
        intents = _intents(eng)
        self.assertEqual(len(intents), 1, "回收后复用原意图节点，不重派新意图")
        self.assertEqual(intents[0]["node_id"], node_id)
        self.assertEqual(intents[0]["status"], "done")
        self.assertEqual(_items(eng)["T1"]["status"], "done")
        eng.close()

    def test_engine_run_continues_when_reclaim_fails(self):
        eng = make_eng(self.tmp)
        router = MockRouter([
            _plan(),
            _tool_call("c1"),
            _report_call("c2", "成功", "回收失败后仍完成"),
            _summary("完成"),
            _plan("done"),
        ])
        engine = Engine(eng, router=router, registry=build_registry(), n_workers=2)
        buf = io.StringIO()
        with mock.patch.object(ExplorationGraph, "reclaim_running",
                               side_effect=RuntimeError("db locked")):
            with redirect_stdout(buf):
                self.assertTrue(engine.run())
        self.assertIn("回收遗留 running 意图失败", buf.getvalue())
        self.assertEqual(_items(eng)["T1"]["status"], "done")
        eng.close()


class TestConfigurableBudgetConstants(unittest.TestCase):
    """C3：PER_INTENT_STEPS / MAX_RESPAWN 支持环境变量，默认语义保持 12/2。"""

    def test_defaults_preserved(self):
        if "CAMTY_PER_INTENT_STEPS" not in os.environ:
            self.assertEqual(PER_INTENT_STEPS, 12)
        if "CAMTY_MAX_RESPAWN" not in os.environ:
            self.assertEqual(MAX_RESPAWN, 2)

    def _run_env_probe(self, overrides: dict) -> subprocess.CompletedProcess:
        root = Path(__file__).resolve().parent.parent
        env = dict(os.environ)
        env.update(overrides)
        code = (
            "import camty.agent.runner as r; import camty.agent.engine as e; "
            "print(r.TOOL_RESULT_LIMIT, e.PER_INTENT_STEPS, e.MAX_RESPAWN)")
        return subprocess.run(
            [sys.executable, "-c", code], capture_output=True, text=True,
            timeout=60, cwd=root, env=env)

    def test_invalid_env_values_fall_back_without_crash(self):
        proc = self._run_env_probe({
            "CAMTY_TOOL_RESULT_LIMIT": "abc",
            "CAMTY_PER_INTENT_STEPS": "",
            "CAMTY_MAX_RESPAWN": "xyz",
        })
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "16000 12 2")
        self.assertIn("回退默认值", proc.stderr)

    def test_below_minimum_env_values_clamped(self):
        proc = self._run_env_probe({
            "CAMTY_TOOL_RESULT_LIMIT": "0",
            "CAMTY_PER_INTENT_STEPS": "-5",
            "CAMTY_MAX_RESPAWN": "-3",
        })
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "200 1 0")

    def test_planner_prompt_uses_really_missing_tool_example(self):
        from camty.agent.engine import PLANNER_SYSTEM

        self.assertIn('"http-fetch" 这类名字不存在', PLANNER_SYSTEM)
        self.assertNotIn('"http-request" 这类名字不存在', PLANNER_SYSTEM)


class TestEngineStateLock(unittest.TestCase):
    """C3：_steps / _model_error_retries 并发访问加锁不丢计数。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_concurrent_bump_steps(self):
        eng = make_eng(self.tmp)
        engine = Engine(eng, router=None, registry=build_registry())
        threads = [
            threading.Thread(target=lambda: [engine._bump_steps() for _ in range(100)])
            for _ in range(8)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(engine._steps, 800, "8 线程各 100 次自增必须恰好等于 800")
        eng.close()

    def test_model_error_retry_claim_bounded_concurrently(self):
        eng = make_eng(self.tmp)
        engine = Engine(eng, router=None, registry=build_registry())
        results = []
        results_lock = threading.Lock()

        def claim():
            value = engine._claim_model_error_retry("T1")
            with results_lock:
                results.append(value)

        threads = [threading.Thread(target=claim) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        successes = sorted(v for v in results if v is not None)
        self.assertEqual(successes, list(range(1, MODEL_ERROR_RETRIES + 1)),
                         "重试额度判断-自增必须原子，只有 MODEL_ERROR_RETRIES 次成功")
        self.assertEqual(engine._model_error_retries["T1"], MODEL_ERROR_RETRIES)
        eng.close()
