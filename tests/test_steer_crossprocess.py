"""跨进程 steer 可见性回归（BUG-24）。

第十六轮实录：引擎进程启动后，外部操作员脚本的 steer() 写进 state.db，
引擎的内存态 context 看不到——S-001 全程未被消费。修复后 steer/take_pending
均先从 db 重读，外部注入对运行中引擎即插即见。
"""

import tempfile
import unittest

from camty.agent.state import Engagement
from camty.guardrail import steer as steer_mod
from tests.test_artex_port import make_eng


class TestCrossProcessSteer(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_external_steer_visible_to_running_engine(self):
        """引擎实例（先构造）+ 操作员实例（后构造）——外部注入必须被引擎看到。"""
        engine_eng = make_eng(self.tmp)          # 模拟运行中引擎：启动时加载 context
        operator_eng = make_eng(self.tmp)        # 模拟外部操作员脚本：同一 yaml

        # 引擎先消费一条自己的指令（进入稳定运行态）
        steer_mod.steer(engine_eng, "引擎侧第一条")
        taken = steer_mod.take_pending(engine_eng)
        self.assertEqual(len(taken), 1)

        # 操作员从外部注入（引擎进程不知道）
        note = steer_mod.steer(operator_eng, "外部注入的转向 S-002")
        self.assertEqual(note["id"], "S-002", "跨进程注入不得撞号")

        # 引擎下一次取用必须看到外部注入（修复点：db 重读）
        taken = steer_mod.take_pending(engine_eng)
        self.assertEqual(len(taken), 1, "外部注入对运行中引擎必须可见")
        self.assertIn("外部注入", taken[0]["message"])
        engine_eng.close()
        operator_eng.close()

    def test_consume_persists_across_instances(self):
        """消费标记落 db：新实例（模拟引擎重启）不重复消费。"""
        eng1 = make_eng(self.tmp)
        steer_mod.steer(eng1, "只消费一次")
        taken = steer_mod.take_pending(eng1)
        self.assertEqual(len(taken), 1)
        eng1.close()

        eng2 = make_eng(self.tmp)  # 新进程：从 db 加载
        pending = steer_mod.pending_summary(eng2)
        self.assertEqual(pending, [], "已消费指令对新实例不得重现")
        taken2 = steer_mod.take_pending(eng2)
        self.assertEqual(taken2, [], "重启后不得重复消费")
        eng2.close()

    def test_id_sequence_cross_process(self):
        """跨进程连续注入：ID 单调递增不撞号。"""
        eng_a = make_eng(self.tmp)
        eng_b = make_eng(self.tmp)
        n1 = steer_mod.steer(eng_a, "第一条")
        n2 = steer_mod.steer(eng_b, "第二条")
        n3 = steer_mod.steer(eng_a, "第三条")
        self.assertEqual([n1["id"], n2["id"], n3["id"]], ["S-001", "S-002", "S-003"])
        eng_a.close()
        eng_b.close()


if __name__ == "__main__":
    unittest.main()
