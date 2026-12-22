"""探索图：每交战的推进链（goal/intent/fact/finding/hint）+ 过程跟踪检索。

借鉴 ARTEX 探索图语义：节点以 spawns/yields/derived_from/proves 边连成血缘，
锚点把节点挂到资产图的资产上。TraceStore 记录每个 intent 的执行过程，
供后续 worker 跨意图检索（过程级信息交换）。
"""

from __future__ import annotations

import threading

from camty.agent.state import Engagement

NODE_KINDS = ("goal", "intent", "fact", "finding", "hint", "retest")
_counter_value = 0
_lock = threading.Lock()


def _next_id(prefix: str) -> str:
    global _counter_value
    with _lock:
        _counter_value += 1
        return f"{prefix}-{_counter_value:03d}"


def _seed_counter(min_suffix: int) -> None:
    """重启续跑：把模块级计数器抬到不低于库中已有节点最大编号，防 ID 复用覆盖。"""
    global _counter_value
    with _lock:
        if min_suffix > _counter_value:
            _counter_value = min_suffix


class ExplorationGraph:
    def __init__(self, eng: Engagement):
        self.eng = eng
        self.db = eng.db
        self._loaded = False

    def _ensure_loaded(self) -> None:
        if not self._loaded:
            state = self.db.load_exploration()
            self._nodes = {n["node_id"]: n for n in state["nodes"]}
            self._edges = state["edges"]
            self._anchors = state["anchors"]
            max_suffix = 0
            for nid in self._nodes:
                tail = str(nid).rsplit("-", 1)[-1]
                if tail.isdigit():
                    max_suffix = max(max_suffix, int(tail))
            if max_suffix:
                _seed_counter(max_suffix)
            self._loaded = True

    def _flush(self) -> None:
        self._loaded = False

    # ---- 节点与边 ----

    def add_node(self, kind: str, title: str, payload: dict | None = None,
                  node_id: str | None = None) -> str:
        if kind not in NODE_KINDS:
            raise ValueError(f"未知节点类型 {kind}，可选: {NODE_KINDS}")
        node_id = node_id or _next_id({"goal": "G", "intent": "I", "fact": "T",
                                       "finding": "D", "hint": "H", "retest": "R"}[kind])
        import json
        import time

        self.db.add_exploration_node(
            node_id, kind, title,
            json.dumps(payload, ensure_ascii=False) if payload else None)
        self._flush()
        return node_id

    def set_status(self, node_id: str, status: str) -> None:
        """pending/running/done/blocked。"""
        self.db.update_exploration_status(node_id, status)
        self._flush()

    def reclaim_running(self) -> int:
        """启动回收僵尸 running 意图：状态回退 pending 供重新认领。"""
        self._ensure_loaded()
        reclaimed = 0
        for node in list(self._nodes.values()):
            if node["kind"] == "intent" and node["status"] == "running":
                self.db.update_exploration_status(node["node_id"], "pending")
                reclaimed += 1
        if reclaimed:
            # 强制刷新缓存：后续读取从库重载，避免继续看到旧 running 状态
            self._flush()
        return reclaimed

    def link(self, src: str, dst: str, relation: str) -> None:
        """血缘边：spawns/derived_from/yields/proves。"""
        self.db.add_edge(src, dst, relation)
        self._flush()

    def anchor(self, node_id: str, asset_key: str) -> None:
        self.db.anchor(node_id, asset_key)
        self._flush()

    # ---- 读取 ----

    def nodes(self) -> list[dict]:
        self._ensure_loaded()
        return list(self._nodes.values())

    def intents_pending(self) -> list[dict]:
        self._ensure_loaded()
        return [n for n in self._nodes.values()
                if n["kind"] == "intent" and n["status"] == "pending"]

    def overview(self) -> dict:
        """planner 态势：目标/进行中意图/事实/发现计数 + 最近节点。"""
        self._ensure_loaded()
        by_kind: dict[str, int] = {}
        for n in self._nodes.values():
            by_kind[n["kind"]] = by_kind.get(n["kind"], 0) + 1
        return {
            "counts": by_kind,
            "goal": next((n for n in self._nodes.values() if n["kind"] == "goal"), None),
            "pending_intents": len(self.intents_pending()),
            "recent": sorted(self._nodes.values(),
                             key=lambda n: n["updated_ts"] or "")[-10:],
        }

    def graph(self) -> dict:
        """双图导出（报告/面板用）。"""
        self._ensure_loaded()
        return {
            "nodes": list(self._nodes.values()),
            "edges": self._edges,
            "anchors": self._anchors,
        }

    # ---- 过程跟踪 ----

    def trace(self, node_id: str | None, step: int, tool: str, args: dict,
              result_summary: str, evidence: str | None = None) -> None:
        import json

        self.db.add_activity(
            node_id, step, tool,
            json.dumps(args, ensure_ascii=False, default=str)[:800],
            result_summary[:800], evidence,
        )

    def search_traces(self, query: str, exclude_node: str | None = None,
                      limit: int = 20) -> list[dict]:
        """跨意图检索执行过程（排除自己，避免自我循环）。"""
        return self.db.search_activity(query, exclude_node=exclude_node, limit=limit)


class Todolist:
    """跨轮共享规划待办：攻击链串行依赖逐步派意图（ARTEX 语义）。"""

    def __init__(self, eng: Engagement):
        self.eng = eng
        self.db = eng.db

    def replace(self, items: list[dict]) -> None:
        self.db.sync_todolist(items)

    def items(self) -> list[dict]:
        return self.db.load_todolist()

    def mark(self, item_id: str, status: str, note: str = "",
             blocked_reason: str | None = None) -> None:
        # 并发安全：引擎多 worker 会并发 mark 不同项——RMW（load→改→全表重插）
        # 会让后提交者覆盖前者的状态更新，必须走单条原子 UPDATE。
        # blocked_reason（R7-A 机制 2）：blocked 子类 infra/verify_failed/tactical，
        # 由引擎终态分流写入；语义细节见 StateDB.mark_todolist_item。
        self.db.mark_todolist_item(item_id, status, note, blocked_reason=blocked_reason)

    def ready_items(self) -> list[dict]:
        """前置已完成的 pending 项。F- 开头为台账事实（非任务）——视为已满足。

        依赖只有 done 满足：blocked/exhausted 同样不满足依赖（R7-A 机制 2——
        ARTEX 终态分流：exhausted 撞预算≠完成，探了没做完的步骤照样挡住下游，
        下游不得越过未完成的前置推进）。
        """
        items = self.items()
        done = {i["item_id"] for i in items if i["status"] == "done"}
        def satisfied(d: str) -> bool:
            if d in done:
                return True
            return d.startswith("F-") or d.startswith("I-")  # 事实/外部条件非任务
        return [
            i for i in items
            if i["status"] == "pending" and all(satisfied(d) for d in i.get("depends_on") or [])
        ]

    def summary(self) -> str:
        items = self.items()
        if not items:
            return "（todolist 空）"
        return "\n".join(
            # blocked 子类内联（R7-A 机制 2）：规划者按 infra/verify_failed/tactical
            # 分流重派方向，子类必须在 summary 里可见
            f"{i['item_id']} [{i['status']}"
            + (f"/{i['blocked_reason']}" if i.get("blocked_reason") else "") + "]"
            + f" {i['title']}"
            + (f"（前置 {','.join(i['depends_on'])}）" if i.get("depends_on") else "")
            # BUG-12：note 片段随行暴露——规划者需要看见失败原因与"重派预算耗尽"标记
            + (f" | {(i.get('note') or '')[:60]}" if i.get("note") else "")
            for i in items
        )
