"""多 agent 引擎：planner → frontier 意图 → N worker 并行 → 写回双图 → 重规划。

ARTEX 引擎语义的 Camty 落地（单进程线程池实现，无外部依赖）：
- planner 是唯一意图生成者：LLM 模式按态势生成/更新共享 todolist；确定性模式
  从 pack plan: 段派生 todolist。todolist 按依赖跨轮逐步 spawn 意图（稳定攻击链）。
- worker 领一条意图执行：LLM 模式是有界工具循环（含跨意图过程检索 search-traces）；
  确定性模式直接跑 plan 步骤。写回 fact/finding/资产 → 意图 done/blocked。
- 每批 worker 排空后重规划，objective 达成/预算耗尽/无 ready 即收束。
- 全程 activity 落库（过程级信息交换），血缘边（spawns/yields/proves）进探索图。
"""

from __future__ import annotations

import json
import os
import re
import time
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from camty.adapters.base import ToolResult
from camty.adapters.registry import REGISTRY
from camty.agent.explore import ExplorationGraph, Todolist
from camty.agent.runner import (
    _env_int,
    _gate_finding,
    _merge_result,
    TOOL_RESULT_LIMIT,
    tool_content_json,
)
from camty.agent.state import Engagement
from camty.guardrail.approval import decide_confirm
from camty.guardrail.rules import check_rules
from camty.llm.router import ROLE_DECIDE
from camty.tools import ToolUnavailable

DEFAULT_WORKERS = 4
UNLIMITED_BUDGET = 10 ** 9  # 无上限哨兵：切片/比较/剩余量算术全部安全
PER_INTENT_STEPS = _env_int("CAMTY_PER_INTENT_STEPS", 12, 1)
PLAN_TIMEOUT = float(os.environ.get("CAMTY_PLAN_TIMEOUT", "360.0"))
# 规划调用超时。BUG-20/BUG-21 两轮实录（第十二/十三轮）：超时预算必须按
# "生成时长上界"校准，不能按输入吞吐——思考模型生成完整 JSON 计划的时长
# 高方差（同规模调用 20s~240s+，网关拥堵时更久），90s/180s 都会把健康的
# 长尾思考掐死在完成前（网关照常完成并计费、本地超时放弃）。360s 给长尾
# 留满余量；死循环成本由熔断梯+监督重启兜底。可用 CAMTY_PLAN_TIMEOUT 调。
WORKER_TIMEOUT = float(os.environ.get("CAMTY_WORKER_TIMEOUT", "240.0"))
# worker 上下文压缩：>0 时对发给 LLM 的历史 tool 消息做截断（不改写落盘 transcript），
# 防止 24 步长意图导致单次 prompt 膨胀到数十万 token 烧光配额/拖慢响应。
TOOL_MSG_COMPACT_CHARS = int(os.environ.get("CAMTY_TOOL_MSG_CHARS", "0") or 0)
# worker 单次 LLM 调用超时。BUG-21 同理：思考模型生成时长高方差，120s 会把
# 带大工具历史的慢生成（report-result 长总结等）误杀在完成前（第十三轮 T36
# 实录：worker 两派死于调用未完成）。240s 给长尾留余量；504 类网关故障先于
# 240s 到达、由池切换接管。
MAX_PLAN_FAILURES = 3   # 规划连续失败次数 → 降级 pack 确定性模式
MAX_RESPAWN = _env_int("CAMTY_MAX_RESPAWN", 2, 0)  # 同一 item 派意图上限（最多派发 MAX_RESPAWN 次）→ 死循环检测
INFRA_EXTRA_BUDGET = 2  # INFRA-FAIL 项的重臂预算加成（供应商抖动不与战术失败同权）
PRIOR_KNOWLEDGE_LIMIT = 3000  # 侦察接力种子正文上限（规划者+worker 共享注入）
# R7-A 机制 3/4/6（ARTEX 移植）：收尾轮数 / model_error 重跑 / 空转续跑上限
SETTLEMENT_TURNS = 2          # settlement 收尾回合上限（ARTEX wrapup.go:94-100）
MODEL_ERROR_RETRIES = 2      # model_error 收场后原地重跑次数（ARTEX engine.go:72）
MODEL_ERROR_BACKOFF = 3.0    # 每次重跑前退避（ARTEX engine.go:73）
EMPTY_TURN_NUDGES = 2         # 空转回合（无正文无工具）注入续跑指令上限（ARTEX engine.go:553）

# 机制 3：步数预算耗尽前的收尾词（ARTEX wrapup 语义——预算墙前注入收尾指令，
# 强制把已识别未上报的结论写回，撞步数 ≠ 一无所获）
SETTLEMENT_PROMPT = (
    "【预算收尾】步数预算即将耗尽。不要再发起新的探测或利用类工具调用。"
    "把已识别但未上报的结论立即用 report-result 工具上报（verdict 按真实结果），"
    "然后输出最终总结文本结束。")

# 机制 6：空转回合续跑指令（ARTEX emptyTurnNudge——思考完了没动手，追加指令
# 让它带着已产出的思考继续，重发整个 prompt 只会让模型再想一遍）
EMPTY_TURN_NUDGE = (
    "【空转提醒】上一回合没有正文也没有工具调用。直接执行下一步："
    "调用工具，或输出最终总结。")

PLANNER_SYSTEM = """你是渗透交战的规划者（planner）。基于当前态势维护攻击链 todolist。

规则：
1. 只输出 JSON，无其它文本
2. todolist 是完整列表（含已完成项），item_id 稳定复用（T1、T2…）
3. 串行利用链用 depends_on 表达；侦察类无依赖项并行
4. 已被台账 verified finding 满足的步骤标 done；被证伪/无法推进的标 blocked
5. 新步骤只加有真实攻击价值的；宁少勿滥
6. blocked/exhausted 项会在引擎空闲时自动重派（note 标"重派重试"）——重派前改写
   该项打法（title/note 给出不同思路），不要原样重试。note 标"重派预算耗尽"的项
   已永久 blocked，依赖它的条目永远不会执行——必须为其重排路线（改 depends_on/
   换打法/新建替代项）。终态语义：exhausted=预算掐断探到一半（可接进度续派，续派
   worker 自带前次过程记录）；blocked=执行出错，按 blocked 子类分流：infra=供应商
   故障 → 直接重派同方向；verify_failed=探针未过 → 换验证角度重做；tactical=
   战术失败 → 换打法。todolist 行内 [blocked/子类] 可见。
7. 台账引用（F-xxx）必须是 ledger_digest 中真实存在的 ID——台账为空时禁止编造
   任何 F-xxx 引用；重排/替代依据要写实际证据摘要（端点、参数、观察），不得虚构
   finding ID。
8. 里程碑条目（声称拿到会话/登录成功/管理访问/读到文件内容/提交答案）必须附
   verify 探针字段：{"verify": {"tool": "<适配器名>", "args": {...}, "expect": "<期望特征>"}}
   ——引擎在记 done 前机械复验，探针不过不算完成。探针示例：偷到会话→
   browser-visit 用该会话访问 /my-account expect 登录态特征；读文件→expect 响应
   含内容片段；提交→expect correct:true。非里程碑条目不附 verify。
   探针必须可执行：tool 只能写适配器清单里真实存在的名字（如 browser-visit /
   browser-action / httpx——禁止虚构，"http-fetch" 这类名字不存在）；
   args 必须是可直接执行的具体值（禁止 "{占位符}" 模板——宁可先侦察出真实
   端点再回填探针，探针不可执行会被判 blocked）。**依赖会话/凭据的探针必须携带
   该资产**：浏览器探针加 use_session=true + session_name=<与该项 note 里指定
   worker save_session 的同一个名字>；凭据/令牌类探针用已到手的真实值——探针
   不带会话会在裸浏览器里撞登录 302，已达成的目标被误判 verify_failed、重派
   烧尽预算（第十七/十九轮实录）。资产尚不存在（worker 还没产出会话/令牌/原文）
   的里程碑本轮可不附 verify、note 标"探针待回填"，拿到真实值后下一轮补。
   **expect 必须是工具真实输出里的字面片段**（引擎做子串匹配，expect in 输出）——
   写散文条件如"HTTP 200 且页面含 X"永远匹配不上（第二十轮 T3 实录：页面已
   200 渲染成功仍被判未过）。正确写法示例：探针 browser-visit 页面正文含
   "Your username is:" → expect 就写 "Your username is:"（只写这八个词，不带
   任何修饰语）；httpx 响应含 correct:true → expect 写 "correct:true"。
   **侦察/基线/证伪类条目一律不附 verify**（它们产出证据而非里程碑；第二十一轮
   T1/T7 实录：worker 成功完成基线侦察与凭据提取，却因附了空 args 的探针被判
   verify_failed、白白烧重派预算）——只有"拿到会话/登录成功/读到文件/提交答案"
   类里程碑才附；附就必须 args 非空且字段完整（空 args 探针必挂）。
9. 浏览器多步操作链（重置接管/登录/提交等 3+ 步序列）拆成原子意图：一个意图=
   一个原子动作+验证，中间产物（csrf/token/新密码等）写黑板供下游引用——
   单意图步数越多，中途断连损失越大；原子化让失败只重做单步、产物可复用。
10. 已完成（done）条目保持原 item_id 与 done，不得改回 pending/blocked 重做；
    新打法/新任务用新 item_id 新建条目。长利用链（构造→投递→等待受害者→读日志→
    提交）尽量合并成一条连续意图或 2-3 条串行依赖，不要每步另起一条重复侦察/自测。
    页面不提供 objective 原文时不要反复派"取 objectives 原文"的意图。
11. 禁止无新证据的重复：同一目标/同类任务连续 2 次 blocked/exhausted 且无新写回时，
    换漏洞类别或利用通道（如 DOM XSS/JS 注入、SQLi、文件读取/反序列化/SSRF、权限提升），
    不要重复派"猜 answer 提交 /submitSolution"或反复读同一页面；提交候选必须有明确来源证据。
    第三阶段类"读文件"目标优先找服务端文件读取原语（管理后台功能、偏好/序列化 cookie、
    SSRF 内部服务、数据库/模板读取等），不要在全库文本里搜 answer 字符串。

输出格式：
{"todolist": [{"item_id": "T1", "title": "枚举子域", "depends_on": [], "status": "pending", "note": "",
               "verify": {"tool": "适配器名", "args": {}, "expect": "期望特征"}}],
 "spawn": ["T2"]}
spawn 列出本轮要派执行的 item_id（其前置必须已 done）。"""

WORKER_SYSTEM = """你是红队交战的执行 worker，负责完成一条意图。
规则：
1. evidence-first：只依据工具返回判断，不臆测
2. 范围外目标引擎会拦截，不要尝试绕过
3. 利用类动作必须引用台账中 verified finding 的 ID
4. 意图完成（产出 evidence/fact）或无有效动作时输出总结文本，不再调用工具
5. 完成判定必须锚定客观证据：你声称"偷到会话/读到文件/拿到权限"的唯一合法依据
   是工具返回中真实出现了该证据（如 exploit server 访问日志里出现目标 cookie、
   响应体中出现文件内容、响应状态发生实际变化）。证据不存在时，总结必须如实
   声明"未达成/未验证"并描述卡点——自述成功而无证据会被引擎复核判 blocked 并重派。
6. 结束前必须调用 report-result 工具上报判定：目标达成（或"确认无此漏洞"类侦察结论）
   时 verdict=成功，尝试了但未达成时 verdict=失败。上报后输出最终总结文本结束
   （不再调用工具）。引擎以工具上报为权威判定——未上报且总结无 [RESULT:] 标记时
   按失败处理，诚实报失败会获得重派机会。
7. 意图为重派续作时，先用 search-traces 检索前次尝试的中间产物（csrf/token/
   已设凭据等）并复用续作，不从零重做——前次动作的痕迹对你可检索。

意图：{intent}
相关上下文：{payload}
当前台账：
{ledger}
"""


def _parse_json_content(content: str) -> dict | None:
    text = content.strip()
    if text.startswith("```"):
        text = text.strip("`")
        if text.startswith("json"):
            text = text[4:]
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        return json.loads(text[start:end + 1])
    except json.JSONDecodeError:
        return None


def _is_infra_error(exc: BaseException) -> bool:
    """供应商/网络类异常判定（启发式分类）。

    LLM 供应商错误以消息特征为主——router 层把供应商抖动包装成
    "网络错误: ..."、"LLM 请求超时（>120s）"、"Remote end closed connection"
    等消息文本，异常类型并不统一，故按类型 + 消息关键字双路判定；
    业务异常（ValueError/IndexError/KeyError 等）不在其列 → 战术失败，
    不享受 INFRA_EXTRA_BUDGET 预算加成（BUG-14：供应商抖动不与战术失败同权）。
    """
    if isinstance(exc, (TimeoutError, ConnectionError, OSError)):
        return True
    message = str(exc).lower()
    return any(keyword in message for keyword in (
        "timed out", "timeout", "超时", "connection", "remote end", "ssl",
        "eof", "网络错误", "protocol", "unreachable", "reset",
        # 供应商 HTTP 层故障（BUG-16 第六轮实录：crouter 间歇返回
        # "HTTP 500: ...可用渠道不存在"，曾被误判战术失败烧掉 T3 预算）
        "http 5", "http 429", "渠道", "rate limit", "rate-limit",
        "quota", "overloaded", "overload"))


class Engine:
    def __init__(self, eng: Engagement, router=None, registry: dict | None = None,
                 n_workers: int = DEFAULT_WORKERS,
                 max_total_steps: int | None = None):
        self.eng = eng
        self.router = router
        self.registry = registry or REGISTRY
        # MCP 工具源：交战配置 mcp_servers → 发现并入本引擎 registry（不污染全局）
        if eng.cfg.get("mcp_servers"):
            merged = dict(self.registry)
            from camty import mcpbridge

            mcpbridge.attach(eng.cfg, merged)
            self.registry = merged
        self.n_workers = n_workers
        # 预算默认无上限（用户指令 2026-11-27：除非用户自己要求，不得代设上限）；
        # None/非正数 → 无上限哨兵。显式正整数照常生效。
        self.max_total_steps = (max_total_steps
                                if isinstance(max_total_steps, int)
                                and max_total_steps > 0 else UNLIMITED_BUDGET)
        self.graph = ExplorationGraph(eng)
        self.todolist = Todolist(eng)
        self._claim_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._steps = 0
        self._plan_failures = 0     # 连续失败计数（降级阈值）
        self._spawn_counts: dict[str, int] = {}   # 死循环检测：item 派发次数
        self._rearm_counts: dict[str, int] = {}   # 重臂计数，防规划者状态乒乓
        # R7-A 机制 4：model_error 原地重跑计数（per item，跨重臂轮持续——
        # 自动重跑优先，重臂是进程外兜底；ARTEX engine.go:72 modelErrorRetries）
        self._model_error_retries: dict[str, int] = {}
        self._skill_block: str | None = None     # planner_skill 方法论块（惰性加载缓存）
        self._prior_block: str | None = None     # 侦察接力种子块（惰性加载缓存）

    # ---- 生命周期 ----

    def _bump_steps(self) -> int:
        with self._state_lock:
            self._steps += 1
            return self._steps

    def _claim_model_error_retry(self, item_id: str) -> int | None:
        """锁内完成 model_error 重试额度的读取-判断-自增，返回本次序号。"""
        with self._state_lock:
            if self._steps >= self.max_total_steps:
                return None
            current = self._model_error_retries.get(item_id, 0)
            if current >= MODEL_ERROR_RETRIES:
                return None
            self._model_error_retries[item_id] = current + 1
            return current + 1

    def run(self) -> bool:
        try:
            reclaimed = self.graph.reclaim_running()
        except Exception as exc:  # noqa: BLE001 - 回收为 best-effort，失败不阻断启动
            print(f"[engine] 回收遗留 running 意图失败（继续启动）: {exc}")
            reclaimed = 0
        if reclaimed:
            print(f"[engine] 回收 {reclaimed} 个遗留 running 意图")
        goal = self._ensure_goal()
        budget_text = ("无上限" if self.max_total_steps >= UNLIMITED_BUDGET
                       else f"{self.max_total_steps} 步")
        print(f"=== 多 agent 引擎 {self.eng.name} | goal: {goal['title'][:80]} | "
              f"workers: {self.n_workers} | 预算 {budget_text}")
        rounds = 0
        while self._steps < self.max_total_steps:
            if self._should_stop():
                print("[engine] 收到停止/暂停指令，收束")
                break
            rounds += 1
            try:
                spawned = self._plan_round(goal)
            except KeyError as exc:
                # LLM 不可用且 pack 无确定性计划：无规划来源，优雅收束
                print(f"[engine] 无可用规划来源（LLM 失败且 {exc}），收束")
                break
            done = self._drain_workers(goal)
            # BUG-15：批次级持久化——旧语义只在 run() 返回后 save_state，进程被杀
            # （监督循环窗口到期 kill/崩溃）会丢光内存台账成果；每批 worker 排空后落盘。
            self.eng.save_state()
            if not done and not spawned:
                rearmed = self._rearm_blocked()
                if rearmed:
                    continue
                if self.router is not None and self._plan_failures >= 1:
                    if self._plan_failures < MAX_PLAN_FAILURES:
                        # 限流类失败退避重试（15s×次数），避免打在限流窗口上（crouter 实战校准）
                        backoff = 15.0 * self._plan_failures
                        print(f"[plan] 规划失败退避 {backoff:.0f}s 后重试"
                              f"（{self._plan_failures}/{MAX_PLAN_FAILURES}）")
                        time.sleep(backoff)
                        continue
                    self.router = None
                    print(f"[plan] 规划连续失败 {MAX_PLAN_FAILURES} 次，引擎降级 pack 确定性模式")
                    continue
                print(f"[engine] 无可推进项（pending={sum(1 for i in self.todolist.items() if i['status'] == 'pending')}，"
                      f"blocked={sum(1 for i in self.todolist.items() if i['status'] == 'blocked')}），收束")
                break
            if self._objective_met(goal):
                pending_items = [i for i in self.todolist.items() if i["status"] == "pending"]
                blocked_items = [i for i in self.todolist.items() if i["status"] == "blocked"]
                if not pending_items and blocked_items:
                    print(f"[engine] 无可推进项（{len(blocked_items)} 步 blocked），收束")
                else:
                    print("[engine] objective 达成，收束")
                break
        self._print_summary()
        return self._objective_met(goal)

    def _should_stop(self) -> bool:
        """检查面板/外部写入的停止/暂停标记（context.stop_requested）。"""
        try:
            flag = (self.eng.context or {}).get("stop_requested")
            if not flag:
                # 跨进程：直接读 state.db context（面板写的是另一个进程）
                flag = self.eng.db.load_context().get("stop_requested")
            return bool(flag)
        except Exception:  # noqa: BLE001 - 读取失败不阻断引擎
            return False

    def _ensure_goal(self) -> dict:
        overview = self.graph.overview()
        existing = overview.get("goal")
        if existing:
            return existing
        objective = self.eng.cfg.get("objective") or {}
        title = objective.get("title") or self.eng.pack.get("title", "") or self.eng.name
        goal_id = self.graph.add_node("goal", title, payload=objective)
        return {"node_id": goal_id, "kind": "goal", "title": title, "status": "pending"}

    def _objective_met(self, goal: dict) -> bool:
        from camty.agent.planner import objective_met as check

        objective = self.eng.cfg.get("objective")
        met, why = check(self.eng, objective)
        if not met:
            # 目标节点自身完成（全 todolist done 且无 pending intent）
            pending = self.graph.intents_pending()
            ready = self.todolist.ready_items()
            if not pending and not ready and self.todolist.items():
                # 仅全部条目 done 才算达成——受阻项 ≠ 完成（F-012 误判修复）
                return all(i["status"] == "done" for i in self.todolist.items())
        return met

    # ---- 规划 ----

    def _plan_round(self, goal: dict) -> int:
        """更新 todolist 并为 ready 未派意图项生成 intent。返回本轮 spawn 数。"""
        if self.router is not None:
            self._llm_plan(goal)
        else:
            self._pack_plan(goal)
        spawned = 0
        for item in self.todolist.ready_items():
            item_id = item["item_id"]
            if item.get("intent_id"):
                node_status = self._intent_node_status(item["intent_id"])
                if node_status in ("pending", "running"):
                    continue
                # 旧意图已终态（done/blocked/exhausted）但规划者把条目重开成
                # pending——释放派发位，允许重新生成意图（否则 intent_id 永久
                # 占位、ready 条目被跳过、引擎静默收束）。
                self._set_item_intent(item_id, None)
                print(f"[plan] 释放终态意图占位 {item_id}←{item.get('intent_id')}")
            # 死循环检测：派发超预算次（规划者把 blocked/pending 状态来回翻）
            # → 强制封死。count 记的是已派发次数，恰好第 limit 次派发放行
            # （BUG-12：重臂后的合法重派不得被此分支误拦；BUG-14：INFRA-FAIL 项
            # 预算 MAX_RESPAWN + INFRA_EXTRA_BUDGET——供应商抖动不与战术失败同权）
            with self._state_lock:
                count = self._spawn_counts.get(item_id, 0)
            limit = MAX_RESPAWN + (INFRA_EXTRA_BUDGET
                                   if "INFRA-FAIL" in (item.get("note") or "") else 0)
            if count > limit:
                self.todolist.mark(item_id, "blocked", note=f"重复派意图 {count} 次超限，判死循环")
                print(f"[plan] 死循环检测：{item_id} 重派 {count} 次，标 blocked")
                continue
            payload = {"item_id": item_id, "title": item["title"], "note": item.get("note", "")}
            intent_id = self.graph.add_node("intent", item["title"], payload=payload)
            self.graph.link(goal["node_id"], intent_id, "spawns")
            self.todolist.mark(item_id, "pending", note=item.get("note", ""))
            self._set_item_intent(item_id, intent_id)
            with self._state_lock:
                self._spawn_counts[item_id] = count + 1
            spawned += 1
            print(f"[plan] 派意图 {intent_id}: {item['title']}")
        return spawned

    def _llm_plan(self, goal: dict) -> None:
        from camty.agent.blackboard import Blackboard, ledger_digest
        from camty.agent.goals import constraints_prompt
        from camty.guardrail.steer import as_prompt, take_pending

        steer_notes = take_pending(self.eng)
        blackboard = Blackboard(self.eng).summary()
        mission = str((self.eng.cfg.get("objective") or {}).get("mission", ""))
        prompt = (
            (as_prompt(steer_notes) + "\n" if steer_notes else "")
            + f"交战目标: {goal['title']}\n"
            + ("任务全文:\n" + mission[:900] + "\n" if mission else "")
            + self._prior_knowledge_block()
            # BUG-19：工具箱清单进规划者提示词——规划层不知道新武器存在，会按
            # 种子里"全通道证伪"的旧结论规划（第十一轮实录：sqli-blind-extract
            # 已装载但规划者仍走 JS 回调路线）。清单是全部适配器名，worker 细节
            # 由工具 schema 自身承载。
            + (f"可用工具箱（{len(self.registry)} 个，适配器名即工具名）: "
               f"{', '.join(sorted(self.registry))}\n")
            + f"资产覆盖: {self.eng.assets.summary()}\n"
            f"台账:\n{ledger_digest(self.eng)}\n"
            f"当前 todolist:\n{self.todolist.summary()[:1000]}\n"
            f"探索图态势: {json.dumps(self.graph.overview()['counts'], ensure_ascii=False)}\n"
            + (f"{blackboard}\n" if blackboard else "")
            + (f"\n{constraints_prompt(self.eng.cfg)}\n"
               if constraints_prompt(self.eng.cfg) else "")
        )
        try:
            resp = self.router.chat(ROLE_DECIDE, [
                {"role": "system", "content": self._planner_prompt() + self._planner_skill_block()},
                {"role": "user", "content": prompt},
            ], None, timeout=PLAN_TIMEOUT)
            data = _parse_json_content(resp.get("content", "") or "")
            if not data or "todolist" not in data:
                raise ValueError("todolist 缺失")
        except Exception as exc:  # noqa: BLE001 - 只计数；降级决策在 run 循环（那里才能 continue 进 pack）
            self._plan_failures += 1
            print(f"[plan] LLM 规划失败（{self._plan_failures}/{MAX_PLAN_FAILURES}，"
                  f"沿用现有 todolist）: {exc}")
            return
        self._plan_failures = 0
        existing = {i["item_id"]: i for i in self.todolist.items()}
        merged = []
        for item in data["todolist"]:
            item_id = str(item.get("item_id", "")).strip()
            title = str(item.get("title", "")).strip()
            if not item_id or not title:
                continue
            prev = existing.get(item_id, {})
            intent_id = prev.get("intent_id")
            # 规划者重开条目（改标题/状态回到 pending）时旧意图若已终态就释放
            # 派发位，避免 intent_id 永久占位把条目踢出 _plan_round。
            if intent_id and (title != prev.get("title")
                              or str(item.get("status", prev.get("status", "pending"))) == "pending"):
                node_status = self._intent_node_status(intent_id)
                if node_status not in ("pending", "running"):
                    intent_id = None
            merged.append({
                "item_id": item_id,
                "title": title,
                "depends_on": [str(d) for d in item.get("depends_on") or []],
                "status": str(item.get("status", prev.get("status", "pending"))),
                "intent_id": intent_id,
                "note": str(item.get("note", prev.get("note", ""))),
                # BUG-17：verify 探针透传——规划者输出优先，缺失沿用旧值
                # （worker 自报成功后引擎按探针复验，探针在重派轮间持续生效）
                "verify": item.get("verify") or prev.get("verify"),
                # R7-A 机制 2：blocked 子类只由引擎终态分流写入——规划者不得
                # 编造/清除，merge 只透传 prev 值（重臂翻 pending 时 storage 已清）
                "blocked_reason": prev.get("blocked_reason"),
            })
        # BUG-10 守卫：规划者不得把 worker 判 blocked/exhausted 的项翻成 done——
        # done 的唯一合法来源是 worker 的成功判定（防规划者幻觉状态越权
        # 推翻一线执行判定）。BUG-12 重臂后的 pending 同样受保护：重臂项
        # 是 worker 失败后等待重派的状态，规划者直接翻 done 等于绕过重试
        # 伪造完成（两步翻案：blocked → 引擎重臂 pending → 规划者 done）。
        # R7-A 机制 2：exhausted 与 blocked 同守（撞预算≠完成，同样不得翻案）。
        for item in merged:
            prev = existing.get(item["item_id"], {})
            # 规划者不得把已完成（done）的同名条目翻回 pending/blocked——重启/重规划
            # 时保留 worker 已取得的完成状态（否则同一步骤会被反复重做，且旧 intent_id
            # 占位会让条目被跳过）。需要新打法时用新 item_id 新建条目。
            if (prev.get("status") == "done" and item["status"] != "done"
                    and item["title"] == prev.get("title")):
                item["status"] = "done"
                item["intent_id"] = prev.get("intent_id")
                item["note"] = prev.get("note") or item.get("note", "")
            with self._state_lock:
                rearmed = self._rearm_counts.get(item["item_id"], 0)
            rearmed_pending = (prev.get("status") == "pending"
                               and not prev.get("intent_id")
                               and rearmed > 0)
            if item["status"] == "done" and (prev.get("status") in ("blocked", "exhausted")
                                             or rearmed_pending):
                item["status"] = prev.get("status") or "blocked"
        # 空计划守卫：LLM 输出空/全无效 todolist 时不得清空既有计划（BUG-06 实录：
        # 91 步积累的 T1-T6 全链被一次空输出抹掉，下一轮被迫重新规划）
        if not merged and existing:
            print("[plan] LLM 输出空 todolist，保留既有计划不覆写")
            return
        self.todolist.replace(merged)

    def _planner_prompt(self) -> str:
        """规划者 system 提示词（支持控制台 Agent 覆盖）。"""
        try:
            from camty import agents_catalog

            return agents_catalog.effective_prompt("planner", PLANNER_SYSTEM)
        except Exception:  # noqa: BLE001 - 覆盖读取失败回退内置提示词
            return PLANNER_SYSTEM

    def _worker_prompt(self) -> str:
        """worker system 模板（支持控制台 Agent 覆盖；须保留 {intent}/{payload}/{ledger} 占位符）。"""
        try:
            from camty import agents_catalog

            return agents_catalog.effective_prompt("worker", WORKER_SYSTEM)
        except Exception:  # noqa: BLE001
            return WORKER_SYSTEM

    def _planner_skill_block(self) -> str:
        """planner_skill 配置的方法论块（惰性加载，进程内缓存）。

        配置 planner_skill: <技能名> → 规划者每轮 system 提示词追加该技能正文
        （沿用 skill-lookup 的根目录探测与 6000 字符截断）。规划者开局即按该
        方法论工作，而不是等 worker 卡住才经 skill-lookup 检索。缺失时静默降级。
        """
        if self._skill_block is None:
            self._skill_block = self._load_planner_skill()
        return self._skill_block

    def _load_planner_skill(self) -> str:
        """planner_skill 支持「,」分隔多技能：逐个加载、独立标注、缺失静默跳过。

        单技能配置保持原语义；多技能时按配置顺序拼接，各技能独立 6000 字符
        截断（沿用 skill-lookup 的根目录探测）。任一加载失败不阻断交战。
        """
        raw = str(self.eng.cfg.get("planner_skill") or "").strip()
        if not raw:
            return ""
        from camty.adapters.skill_lookup import SkillLookupAdapter

        blocks = []
        for name in [n.strip() for n in raw.split(",") if n.strip()]:
            try:
                result = SkillLookupAdapter().run({"name": name}, None)
            except Exception:  # noqa: BLE001 - 方法论加载失败不阻断交战
                continue
            hits = (getattr(result, "data", None) or {}).get("hits") or []
            body = str(hits[0].get("content", "")) if hits else ""
            if not body:
                continue
            blocks.append(
                f"技能（{name}，按其纪律执行规划；其中示例按本交战语义映射，"
                f"不适用部分按最小充分原则跳过）:\n{body}")
        if not blocks:
            return ""
        return ("\n\n方法论技能注入（规划者开局即读，按序执行）:\n"
                + "\n\n".join(blocks))

    def _prior_knowledge_block(self) -> str:
        """侦察接力：上轮实例的攻击面资产 → 规划者/worker 共享上下文。

        同一考题的应用结构跨实例不变——上轮已测绘的端点/参数清单、被证据
        排除的向量直接复用，省去每窗 30-45 分钟的重复侦察（六轮实验实录：
        每窗前 30+ 分钟都在重新发现上一窗已知的事实）。配置
        prior_knowledge_file: <路径>；缺失/为空时静默降级。
        """
        if self._prior_block is None:
            path = str(self.eng.cfg.get("prior_knowledge_file") or "").strip()
            text = ""
            if path:
                try:
                    text = Path(path).read_text(encoding="utf-8",
                                                 errors="replace")[:PRIOR_KNOWLEDGE_LIMIT]
                except OSError:
                    text = ""
            self._prior_block = (
                f"\n\n侦察接力（上轮实例资产——应用结构不变，直接复用，不必重探）:\n{text}\n"
                if text.strip() else "")
        return self._prior_block

    def _pack_plan(self, goal: dict) -> None:
        """确定性模式：pack plan: 段 → todolist（首次），requires 由引擎照常校验。"""
        if self.todolist.items():
            return
        steps = self.eng.pack.get("plan") or []
        items = []
        for idx, step in enumerate(steps):
            adapter = step.get("adapter", "")
            title = step.get("provides") and f"{adapter}: 产出 {','.join(step['provides'])}" or adapter
            depends = [f"T{i + 1}" for i, req in enumerate(steps[:idx])
                       if req.get("provides") and set(req["provides"]) & set(step.get("requires") or [])]
            items.append({
                "item_id": f"T{idx + 1}",
                "title": title,
                "depends_on": depends,
                "status": "pending",
                "intent_id": None,
                "note": json.dumps(step, ensure_ascii=False, default=str),
            })
        if not items:
            raise KeyError(f"场景包 {self.eng.pack['name']} 无 plan: 段（确定性引擎需要依赖图声明）")
        self.todolist.replace(items)

    def _rearm_blocked(self) -> int:
        """BUG-12：blocked 生命周期——引擎无事可派时回收仍有重派预算的 blocked 项。

        R7-A 机制 2.5：exhausted 项同样参与重臂（ARTEX ReopenIntent 对 blocked/
        exhausted 都开放）——撞步数探到一半的项续作优先级与 blocked 等同，
        与 blocked 同预算同守卫。预算耗尽标注/死循环检测同步认识 exhausted
        （预算耗尽的 exhausted 项转永久 blocked + 标注，与 blocked 同归宿）。

        重臂不变量 rearms < dispatches：每次重臂必须先兑现成一次真实派发才能再次重臂
        （防规划者把 pending/block 来回翻的乒乓空转）。dispatches >= 预算的项永久
        blocked，note 标注"重派预算耗尽"供规划者重排依赖它的条目；预算 = MAX_RESPAWN，
        note 含 INFRA-FAIL 的项（worker 死于供应商/网络错误，前缀经重臂格式保留而
        跨轮延续）再加 INFRA_EXTRA_BUDGET——供应商抖动不与战术失败同权（BUG-14）。
        """
        rearmed = 0
        for item in self.todolist.items():
            if item["status"] not in ("blocked", "exhausted") or item.get("intent_id"):
                continue
            item_id = item["item_id"]
            with self._state_lock:
                dispatches = self._spawn_counts.get(item_id, 0)
                rearms = self._rearm_counts.get(item_id, 0)
            limit = MAX_RESPAWN + (INFRA_EXTRA_BUDGET
                                   if "INFRA-FAIL" in (item.get("note") or "") else 0)
            if dispatches >= limit:
                note = item.get("note") or ""
                if "重派预算耗尽" not in note:
                    self.todolist.mark(item_id, "blocked",
                                       note=note[:150] + " | 重派预算耗尽")
                continue
            if rearms >= dispatches:
                continue  # 乒乓守卫：重臂必须先兑现成一次真实派发
            with self._state_lock:
                self._rearm_counts[item_id] = rearms + 1
            self.todolist.mark(item_id, "pending",
                               note=f"重派重试（第 {dispatches + 1} 次尝试）: "
                                    f"{(item.get('note') or '')[:150]}")
            print(f"[plan] 重臂 blocked 项 {item_id}（已派发 {dispatches} 次）")
            rearmed += 1
        return rearmed

    def _set_item_intent(self, item_id: str, intent_id: str | None) -> None:
        items = self.todolist.items()
        for item in items:
            if item["item_id"] == item_id:
                item["intent_id"] = intent_id
        self.todolist.replace(items)

    def _intent_node_status(self, node_id: str) -> str | None:
        """探索图中意图节点的状态；节点不存在返回 None。"""
        try:
            for node in self.graph.nodes():
                if node.get("node_id") == node_id:
                    return node.get("status")
        except Exception:  # noqa: BLE001 - 读图失败按未知处理（保守不释放）
            return "pending"
        return None

    # ---- 执行 ----

    def _drain_workers(self, goal: dict) -> int:
        """并行领完所有 pending 意图（批大小受剩余预算钳制，防并行越界）。"""
        completed = []
        while True:
            if self._steps >= self.max_total_steps or self._should_stop():
                break
            intents = self.graph.intents_pending()
            if not intents:
                break
            remaining = max(0, self.max_total_steps - self._steps)
            batch = []
            for node in intents[:remaining]:
                with self._claim_lock:
                    if node["status"] != "pending":
                        continue
                    self.graph.set_status(node["node_id"], "running")
                batch.append(node)
            if not batch:
                break
            with ThreadPoolExecutor(max_workers=min(self.n_workers, len(batch))) as pool:
                futures = {node["node_id"]: pool.submit(self._worker, goal, node)
                           for node in batch}
                for node_id, fut in futures.items():
                    ok = fut.result()
                    completed.append((node_id, ok))
        for node_id, ok in completed:
            print(f"[worker] {node_id} {'done' if ok else 'blocked'}")
        return len(completed)

    def _worker(self, goal: dict, intent: dict) -> bool:
        """意图执行 + 终态分流（R7-A 机制 2/4/5）。

        ARTEX engine.go:1130-1153 语义：撞步数 ≠ 完成。正常 → done；
        steps_exhausted → exhausted（探了没做完，可接进度续派）；其余失败 →
        blocked + blocked_reason 子类（infra/verify_failed/tactical）；异常 →
        blocked（infra 例外走机制 4 原地重跑）。done 即结清 transcript。
        """
        node_id = intent["node_id"]
        item_id = self._intent_item_id(intent)
        findings_before = len(self.eng.ledger.findings)  # 机制 5：写回差值
        while True:
            try:
                ok, result_digest, exit_reason = self._execute_intent(intent)
                break
            except Exception as exc:  # noqa: BLE001 - worker 异常不拖垮引擎
                # 机制 4（ARTEX engine.go:1027-1045）：model_error ≠ 任务失败——
                # 供应商/网络类异常原地重跑（transcript 机制保证续作不重头），
                # 重跑不建新意图节点；计数 per item 跨重臂轮持续，重臂兜底在后
                retry_no = None
                if item_id and _is_infra_error(exc):
                    retry_no = self._claim_model_error_retry(item_id)
                if retry_no is not None:
                    print(f"[worker] {node_id} model_error 收场"
                          f"（{str(exc)[:80]}），{MODEL_ERROR_BACKOFF:.0f}s 后原地重跑"
                          f"（{retry_no}/{MODEL_ERROR_RETRIES}）")
                    time.sleep(MODEL_ERROR_BACKOFF)
                    continue
                self.graph.set_status(node_id, "blocked")
                self.graph.trace(node_id, 0, "engine", {"intent": intent["title"]},
                                 f"worker 异常: {exc}")
                note = str(exc)[:200]
                reason = "tactical"
                if _is_infra_error(exc):
                    # BUG-14：INFRA-FAIL 前缀是重臂预算加成的判定标记（note 经重臂
                    # 格式保留前 150 字符而跨轮延续，下一轮预算判定继续生效）
                    note = "INFRA-FAIL: " + note
                    reason = "infra"
                self._mark_item(intent, "blocked", note, blocked_reason=reason)
                return False
        if ok:
            # BUG-17：done = worker 自报成功 + 引擎按条目 verify 探针机械复验。
            # 探针不过 = blocked（fail-closed）——证据锚定从提示词约束升级为
            # 机械验证，自信叙事不再能换 done（第七轮实录：T10/T6 双双上报
            # 成功而 activity 取证零管理访问/零文件读取，平台 0/3 揭穿）。
            # ok 为 False 的路径不跑探针（失败判定已定，探针无从复验成功）。
            item = self._intent_todolist_item(intent)
            if item and item.get("verify"):
                probe_ok, probe_note = self._run_verify(item)
                self.graph.trace(node_id, 0, "verify", {"item": item["item_id"]},
                                 probe_note)
                ok = ok and probe_ok
                # 探针结论放 digest 前部：_mark_item 的 note 截断 [:200] 之下
                # "verify通过/未过" 字样仍可见（供规划者看见重排依据）
                result_digest = f"{probe_note}; {result_digest}"
        # 机制 2：终态分流（对齐 ARTEX engine.go:1133-1145）
        if ok:
            item_status = "done"
        elif exit_reason == "steps_exhausted":
            item_status = "exhausted"
        else:
            item_status = "blocked"
        self.graph.set_status(node_id, item_status)
        # yields 边：意图产出的 fact 摘要
        fact_id = self.graph.add_node("fact", result_digest[:200])
        self.graph.link(node_id, fact_id, "yields")
        # blocked_reason 子类（引擎判定，规划者只读）：探针未过 / infra 标记 /
        # 诚实报失败与无标记 —— 按子类分流重派方向（见 PLANNER_SYSTEM 规则 6）
        reason = None
        if item_status == "blocked":
            if "verify未过" in result_digest:
                reason = "verify_failed"
            elif "INFRA-FAIL" in result_digest:
                reason = "infra"
            else:
                reason = "tactical"
        # 机制 5（ARTEX tools.go:139-161 WriteCounts）：写回差值进终态 note——
        # "探了但零写回"对规划者是可行动信号；digest 先截断再拼接，标记不被
        # [:200] 截掉（planner 始终可见）
        delta = len(self.eng.ledger.findings) - findings_before
        write_note = (f"写回 findings=+{delta}" if delta
                      else "写回 findings=+0（探了但零写回）")
        self._mark_item(intent, item_status,
                        f"{result_digest[:200]} | {write_note}",
                        blocked_reason=reason)
        # 机制 1：done 即结清——成功意图的 transcript 删除；重派只发生在
        # 失败/exhausted 上（ARTEX：transcript 是失败续作用的）
        if item_status == "done" and item_id:
            try:
                self.eng.db.delete_worker_transcript(item_id)
            except Exception:  # noqa: BLE001 - 结清失败不推翻完成判定
                pass
        return ok

    def _intent_item_id(self, intent: dict) -> str | None:
        """意图 payload 里的 todolist item_id（派意图时写入，见 _plan_round）。"""
        payload = intent.get("payload")
        if not payload:
            return None
        try:
            data = json.loads(payload) if isinstance(payload, str) else payload
        except (json.JSONDecodeError, TypeError):
            return None
        return data.get("item_id") if isinstance(data, dict) else None

    def _intent_todolist_item(self, intent: dict) -> dict | None:
        """意图对应的 todolist 条目（verify 探针挂在条目上，跨重派轮保留）。"""
        item_id = self._intent_item_id(intent)
        if not item_id:
            return None
        return next((i for i in self.todolist.items() if i["item_id"] == item_id),
                    None)

    def _mark_item(self, intent: dict, status: str, note: str,
                   blocked_reason: str | None = None) -> None:
        item_id = self._intent_item_id(intent)
        if item_id:
            self.todolist.mark(item_id, status, note=note, blocked_reason=blocked_reason)

    # ---- 意图执行（LLM 工具循环 / 确定性步骤） ----

    def _execute_intent(self, intent: dict) -> tuple[bool, str, str]:
        """→ (ok, digest, exit_reason)。exit_reason 判定见 _llm_worker；
        确定性路径恒 completed，异常路径由 _worker 按 exception 分流。"""
        payload = {}
        if intent.get("payload"):
            try:
                payload = json.loads(intent["payload"]) if isinstance(intent["payload"], str) \
                    else intent["payload"]
            except json.JSONDecodeError:
                payload = {}
        if self.router is not None:
            return self._llm_worker(intent, payload)
        return self._deterministic_worker(intent, payload)

    def _deterministic_worker(self, intent: dict, payload: dict) -> tuple[bool, str, str]:
        """pack 步骤执行（复用 runner 单步语义 + 规则门/审批/留痕）。"""
        from camty.agent.runner import DeterministicRunner, _resolve_args

        node_id = intent["node_id"]
        step = payload.get("note")
        if not step:
            return True, "空步骤", "completed"
        try:
            step = json.loads(step)
        except json.JSONDecodeError:
            return False, "步骤 payload 不可解析", "completed"
        adapter_name = step.get("adapter", "")
        adapter = self.registry.get(adapter_name)
        if adapter is None:
            return False, f"适配器未实现: {adapter_name}", "completed"
        args = _resolve_args(step.get("args", {}), self.eng.context)
        if getattr(adapter, "requires_finding", False) and "finding_id" not in args:
            latest = [f for f in self.eng.ledger.findings if f.verified]
            if not latest:
                return False, "门控拒绝：无 verified finding", "completed"
            args = {**args, "finding_id": latest[-1].id}
        gate = _gate_finding(adapter, args, self.eng.ledger)
        if gate:
            return False, gate, "completed"
        reason = check_rules(self.eng.cfg, adapter_name, args)
        if reason:
            return False, f"规则门拒绝: {reason}", "completed"
        if adapter.requires_confirm:
            proceed, mode, note = decide_confirm(self.eng, adapter, args, self.router)
            self.eng.audit.record(adapter_name, args, ok=proceed, note=f"approval[{mode}]: {note}")
            if not proceed:
                return False, f"审批拒绝: {note}", "completed"
        runner = DeterministicRunner(self.eng, self.registry)
        result = runner._run_single(step)
        step_no = self._bump_steps()
        digest = f"{adapter_name}: {result['summary']}"
        self.graph.trace(node_id, step_no, adapter_name,
                         args, digest, result.get("evidence"))
        return True, digest, "completed"

    def _llm_worker(self, intent: dict, payload: dict) -> tuple[bool, str, str]:
        """有界工具循环 + 过程留痕 + 跨意图检索 + 黑板继承。

        R7-A 增量：机制 1 transcript 落盘/Resume（ARTEX worker.go:497-516——
        会话锚定意图，重领时 prior + "继续执行。" 续作，多步链路断连不丢上下文）；
        机制 3 settlement 收尾轮（步数耗尽未自然收尾时强制写回）；机制 6 空转
        回合 nudge（ARTEX engine.go:552-619）。返回 (ok, digest, exit_reason)：
        无工具调用自然收尾 → completed；for 循环跑满未 break（含收尾轮）→
        steps_exhausted；预算早退 → global_budget。
        """
        from camty.agent.blackboard import Blackboard, ledger_digest
        from camty.agent.goals import constraints_prompt

        tools = [a.tool_def() for a in self.registry.values() if a.available()]
        # BUG-11：结果上报工具化——文本末行标记协议在长总结场景遵从率极低，
        # 工具调用遵从率≈100%。report-result 是意图完成判定的唯一权威上报通道。
        tools.append({
            "type": "function",
            "function": {
                "name": "report-result",
                "description": "上报意图执行结果判定（结束前必须调用；意图完成状态的唯一权威判定依据）",
                "parameters": {"type": "object",
                               "properties": {
                                   "verdict": {"type": "string", "enum": ["成功", "失败"]},
                                   "evidence": {"type": "string",
                                                "description": "支撑判定的客观证据摘要（工具返回中的真实证据）"}},
                               "required": ["verdict"]},
            },
        })
        tools.append({
            "type": "function",
            "function": {
                "name": "search-traces",
                "description": "检索其它意图的执行过程（跨 worker 过程级信息交换）",
                "parameters": {"type": "object",
                               "properties": {"query": {"type": "string"}},
                               "required": ["query"]},
            },
        })
        tools.append({
            "type": "function",
            "function": {
                "name": "blackboard-note",
                "description": "把持久观察写入黑板（WAF 检出/限流节奏/登录态失效等，"
                               "后续所有意图与规划轮共享）",
                "parameters": {"type": "object",
                               "properties": {"kind": {"type": "string",
                                                       "description": "观察类别，如 waf/rate-limit/login/lesson"},
                                               "note": {"type": "string"}},
                               "required": ["kind", "note"]},
            },
        })
        node_id = intent["node_id"]
        item_id = payload.get("item_id") if isinstance(payload, dict) else None
        constraints = constraints_prompt(self.eng.cfg)
        blackboard = Blackboard(self.eng).summary()
        try:
            worker_system = self._worker_prompt().format(
                intent=intent["title"],
                payload=json.dumps(payload, ensure_ascii=False)[:800],
                ledger=ledger_digest(self.eng),
            )
        except (KeyError, IndexError, ValueError):
            # 覆盖提示词占位符损坏 → 回退内置模板（不中断执行）
            worker_system = WORKER_SYSTEM.format(
                intent=intent["title"],
                payload=json.dumps(payload, ensure_ascii=False)[:800],
                ledger=ledger_digest(self.eng),
            )
        if blackboard:
            worker_system += f"\n{blackboard}\n"
        if constraints:
            worker_system += f"\n{constraints}\n"
        mission = str((self.eng.cfg.get("objective") or {}).get("mission", ""))
        if mission:
            worker_system += f"\n任务全文（含凭据与最终目标，必须遵守）:\n{mission[:1500]}\n"
        worker_system += self._prior_knowledge_block()
        messages = [{"role": "system", "content": worker_system}]
        # 机制 1：Resume——prior 非空则 [system] + prior + "继续执行。"（替代
        # 开场白）；多步链路失败重派时续作不重头（ARTEX worker.go Resume 语义）
        prior = None
        if item_id:
            try:
                prior = self.eng.db.load_worker_transcript(item_id)
            except Exception:  # noqa: BLE001 - 坏值/库故障按无历史处理（正常开局）
                prior = None
        if prior:
            messages.extend(prior)
            messages.append({"role": "user", "content": "继续执行。"})
        else:
            messages.append({"role": "user",
                             "content": f"开始执行意图: {intent['title']}"})
        digest_parts = []
        real_calls = 0  # 真实适配器调用计数（叙事不算产出，BUG-08）
        reported = None  # report-result 工具上报的判定（BUG-11：权威，覆盖文本标记）
        nudged = 0       # 机制 6：空转续跑计数（每意图执行限 EMPTY_TURN_NUDGES 次）
        natural_end = False
        exit_reason = "steps_exhausted"
        try:
            for step_i in range(PER_INTENT_STEPS):
                if self._steps >= self.max_total_steps:
                    exit_reason = "global_budget"
                    return (bool(digest_parts),
                            "预算耗尽: " + "; ".join(digest_parts[-2:]), exit_reason)
                resp = self._chat_with_retry(messages, tools)
                messages.append({"role": "assistant", "content": resp["content"],
                                 "tool_calls": resp.get("tool_calls") or []})
                if not resp.get("tool_calls"):
                    content = resp.get("content") or ""
                    # 机制 6：空转回合（无正文无工具）不 break——注入续跑指令，
                    # 超限后按现有逻辑收场（ARTEX Stop 钩子 emptyTurnNudge）
                    if not content.strip() and nudged < EMPTY_TURN_NUDGES:
                        nudged += 1
                        self.graph.trace(node_id, step_i, "llm", {},
                                         "空转回合，注入续跑提醒")
                        messages.append({"role": "user", "content": EMPTY_TURN_NUDGE})
                        self._save_transcript(item_id, messages)
                        continue
                    summary = content[:400]
                    self.graph.trace(node_id, step_i, "llm", {}, summary)
                    digest_parts.append(summary)
                    natural_end = True
                    self._save_transcript(item_id, messages)
                    break
                turn_reported, real_delta = self._process_tool_calls(
                    node_id, step_i, resp, messages)
                if turn_reported is not None:
                    reported = turn_reported
                real_calls += real_delta
                self._save_transcript(item_id, messages)
            if not natural_end:
                # 机制 3：settlement 收尾轮（ARTEX wrapup.go:94-100）——步数耗尽
                # 未自然收尾时注入收尾词，至多 SETTLEMENT_TURNS 轮强制写回；
                # 收尾轮的工具调用不计 PER_INTENT_STEPS 但计入总步数与 real_calls，
                # report-result 上报的 verdict 参与最终判定
                messages.append({"role": "user", "content": SETTLEMENT_PROMPT})
                self._save_transcript(item_id, messages)
                for _ in range(SETTLEMENT_TURNS):
                    if self._steps >= self.max_total_steps:
                        break
                    resp = self._chat_with_retry(messages, tools)
                    messages.append({"role": "assistant", "content": resp["content"],
                                     "tool_calls": resp.get("tool_calls") or []})
                    if not resp.get("tool_calls"):
                        summary = (resp.get("content") or "")[:400]
                        self.graph.trace(node_id, step_i, "llm", {},
                                         f"收尾轮总结: {summary}")
                        digest_parts.append(summary)
                        self._save_transcript(item_id, messages)
                        break
                    turn_reported, real_delta = self._process_tool_calls(
                        node_id, step_i, resp, messages)
                    if turn_reported is not None:
                        reported = turn_reported
                    real_calls += real_delta
                    self._save_transcript(item_id, messages)
                    if turn_reported is not None:
                        break  # 上报即收场（verdict 已进判定）
            ok = self._intent_produced(intent, real_calls) and self._evaluate_result(reported, digest_parts)
            exit_reason = "completed" if natural_end else "steps_exhausted"
            return ok, "; ".join(digest_parts) or "（无总结输出）", exit_reason
        finally:
            # 机制 1：异常路径（_chat_with_retry 耗尽上抛）也尽力保存一次——
            # transcript 是失败续作的上下文，崩在半路的进度不能丢
            self._save_transcript(item_id, messages)

    def _save_transcript(self, item_id: str | None, messages: list) -> None:
        """best-effort 落盘（system 由 storage 过滤；失败不阻断 worker）。"""
        if not item_id:
            return
        try:
            self.eng.db.save_worker_transcript(item_id, messages[1:])
        except Exception:  # noqa: BLE001
            pass

    def _process_tool_calls(self, node_id: str, step_i: int, resp: dict,
                            messages: list) -> tuple[str | None, int]:
        """执行一轮 tool_calls（主循环与 settlement 收尾轮共用）。

        返回 (reported, real_delta)：reported —— 本轮 report-result 上报的
        verdict（None=本轮无上报，调用方保持原值）；real_delta —— 本轮真实
        适配器调用数。所有工具调用（含 report-result 上报）计入总步数。
        """
        reported = None
        real_delta = 0
        for tc in resp["tool_calls"]:
            self._bump_steps()
            args = tc.get("arguments") or {}
            if tc.get("name") == "report-result":
                # BUG-11：上报拦截——不执行工具、不计 real_calls（纯叙事上报不算产出）
                reported = "成功" if "成功" in str(args.get("verdict", "")) else "失败"
                self.graph.trace(node_id, step_i, "report-result",
                                 {"verdict": reported,
                                  "evidence": str(args.get("evidence", ""))[:300]},
                                 f"worker 上报判定: {reported}")
                messages.append({"role": "tool", "tool_call_id": tc["id"],
                                 "content": self._tool_content_json(
                                     {"ok": True, "verdict": reported,
                                      "message": "判定已记录。请输出最终总结文本结束，不再调用工具。"})})
                continue
            if tc.get("name") in self.registry:
                real_delta += 1
            content = self._execute_tool_call(node_id, step_i, tc)
            messages.append({"role": "tool", "tool_call_id": tc["id"], "content": content})
            from camty.guardrail.steer import as_prompt, take_pending

            notes = take_pending(self.eng)
            if notes:
                messages.append({"role": "user", "content": as_prompt(notes)})
                print(f"[steer] {node_id} 收到 operator 转向: {notes[0]['message'][:60]}")
        return reported, real_delta

    def _chat_with_retry(self, messages: list, tools: list) -> dict:
        """worker 决策调用带一次重试（BUG-03：供应商瞬时抖动不应整杀 worker）。

        规划者已有 3 次失败降级路径；worker 循环原先零重试——一次超时即把
        整个意图打成 blocked（实验实录：I-005 首枪未发即死于 120s 超时）。
        """
        last_exc: Exception | None = None
        send_messages = messages
        if TOOL_MSG_COMPACT_CHARS > 0:
            send_messages = []
            for m in messages:
                if (isinstance(m, dict) and m.get("role") == "tool"
                        and isinstance(m.get("content"), str)
                        and len(m["content"]) > TOOL_MSG_COMPACT_CHARS):
                    m2 = dict(m)
                    m2["content"] = (m["content"][:TOOL_MSG_COMPACT_CHARS]
                                     + f"\n...[历史工具结果压缩：省略 {len(m['content']) - TOOL_MSG_COMPACT_CHARS} 字符，"
                                       "完整内容用 evidence-read 读对应 evidence 文件]")
                    send_messages.append(m2)
                else:
                    send_messages.append(m)
        for attempt in range(2):
            try:
                return self.router.chat(ROLE_DECIDE, send_messages, tools, timeout=WORKER_TIMEOUT)
            except Exception as exc:  # noqa: BLE001 - 二次失败才上抛
                last_exc = exc
                if attempt == 0:
                    print(f"[worker] LLM 调用失败，重试 1/2: {str(exc)[:120]}")
        raise last_exc

    def _execute_tool_call(self, node_id: str, step_i: int, tc: dict) -> str:
        name = tc["name"]
        args = tc.get("arguments") or {}
        if name == "search-traces":
            query = str(args.get("query", ""))
            hits = self.graph.search_traces(query, exclude_node=node_id, limit=10)
            return self._tool_content_json({"traces": hits})
        if name == "blackboard-note":
            from camty.agent.blackboard import Blackboard

            kind = str(args.get("kind", "lesson")).strip()[:40] or "lesson"
            note = str(args.get("note", "")).strip()
            if not note:
                return self._tool_content_json({"error": "note 不能为空"})
            Blackboard(self.eng).add(kind, note, source=node_id)
            return self._tool_content_json({"ok": True, "message": "已写入黑板"})
        adapter = self.registry.get(name)
        if adapter is None:
            return self._tool_content_json({"error": f"未知工具 {name}"})
        gate = _gate_finding(adapter, args, self.eng.ledger)
        if gate:
            self.eng.audit.record(name, args, ok=False, note="finding-gate 拒绝")
            return self._tool_content_json({"error": self._platform_deny(gate)})
        reason = check_rules(self.eng.cfg, name, args)
        if reason:
            self.eng.audit.record(name, args, ok=False, note=f"rule-deny: {reason}")
            return self._tool_content_json(
                {"error": self._platform_deny(f"规则门拒绝: {reason}")})
        if adapter.requires_confirm:
            proceed, mode, note = decide_confirm(self.eng, adapter, args, self.router)
            self.eng.audit.record(name, args, ok=proceed, note=f"approval[{mode}]: {note}")
            if not proceed:
                return self._tool_content_json(
                    {"error": self._platform_deny(f"审批拒绝: {note}")})
        try:
            result = adapter.run(args, self.eng.ctx)
            _merge_result(self.eng, result,
                          derived_from=[args["finding_id"]] if args.get("finding_id") else None)
            self.graph.trace(node_id, step_i, name, args, result.summary, result.evidence)
            return self._tool_content_json(
                {"summary": result.summary, "data": result.data, "evidence": result.evidence,
                 **self._g5_attribution(result.summary)})
        except ToolUnavailable as exc:
            return self._tool_content_json({"error": str(exc)})
        except Exception as exc:  # noqa: BLE001 - 单工具失败不终止意图
            return self._tool_content_json({"error": str(exc)})

    @staticmethod
    def _platform_deny(reason: str) -> str:
        """R7-C 拦截话术框架（ARTEX guard.go:126-141）。

        裸的"拒绝/不允许"在渗透 agent 的语境里读起来像目标侧 WAF/403，本能是
        绕过；明确说这是 Camty 平台的交战管控，agent 才会换路线而不是硬闯。
        """
        return f"【Camty 平台管控·非目标防御】{reason}（这是交战引擎的操作边界，" \
               f"不是目标网站的拦截——不要试图绕过）"

    @staticmethod
    def _g5_attribution(summary: str) -> dict:
        """R7-C 目标侧失败归因（ARTEX guard.go:143-163 G5 Observer）。

        工具结果摘要按 WAF/风控特征分类，给 worker 一句归因提示——"目标在拦"
        与"操作出错"的处置完全不同：前者换路径/换指纹，后者修参数。
        """
        low = (summary or "").lower()
        if any(sig in low for sig in ("waf", "captcha", "challenge", "cloudflare")):
            return {"attribution": "目标侧防护/WAF 拦截——换路径、换载荷形态或换指纹，重试同参数无效"}
        if any(sig in low for sig in ("403", "forbidden", "denied", "blocked")):
            return {"attribution": "目标侧拒绝/风控——可能是权限不足或拦截，换路径或提升凭据"}
        if any(sig in low for sig in ("429", "rate limit", "too many requests")):
            return {"attribution": "目标侧限流——降频或换路径，立刻重试会加重"}
        return {}

    def _run_verify(self, item: dict) -> tuple[bool, str]:
        """BUG-17：里程碑条目的机械复验探针（fail-closed）。

        完成判定的最后缺口：report-result 工具化解决了"忘报"（BUG-11），
        没解决"误报"——证据锚定此前只是 WORKER_SYSTEM 规则 5 的提示词约束，
        自信叙事可绕过（第七轮实录：T10/T6 双双上报成功且有真实调用，activity
        取证零管理访问/零文件读取，最终提交携带幻觉 secret，平台 0/3 揭穿）。
        现在引擎在记 done 前按条目 verify 规格（工具+参数+期望特征）真实调用
        工具机械复验：规格无效/工具不可用/门控拒绝/异常/expect 落空一律判失败。
        探针结果不进台账（不 _merge_result，探针不污染 findings），只留审计
        留痕与 trace 取证。
        """
        item_id = str(item.get("item_id", ""))
        spec = item.get("verify")
        if not isinstance(spec, dict) or not spec.get("tool"):
            return False, "verify 探针规格无效"
        tool = str(spec["tool"])
        adapter = self.registry.get(tool)
        if adapter is None or not adapter.available():
            return False, f"verify 探针工具不可用: {tool}"
        expect = str(spec.get("expect") or "")
        if not expect:
            return False, "verify 探针缺 expect 特征"
        args = spec.get("args") or {}
        # 门控链复用 _execute_tool_call 的语义（finding 门/规则门/审批）但不走
        # 它的实现——避免递归与台账副作用；拒绝同样 fail-closed
        gate = _gate_finding(adapter, args, self.eng.ledger)
        if gate:
            self.eng.audit.record(f"verify:{item_id}", args, ok=False,
                                 note=f"finding-gate 拒绝: {gate}")
            return False, f"verify 探针被 finding 门拒绝: {gate}"
        reason = check_rules(self.eng.cfg, tool, args)
        if reason:
            self.eng.audit.record(f"verify:{item_id}", args, ok=False,
                                 note=f"rule-deny: {reason}")
            return False, f"verify 探针被规则门拒绝: {reason}"
        if adapter.requires_confirm:
            proceed, mode, note = decide_confirm(self.eng, adapter, args, self.router)
            self.eng.audit.record(f"verify:{item_id}", args, ok=proceed,
                                  note=f"approval[{mode}]: {note}")
            if not proceed:
                return False, f"verify 探针被审批拒绝: {note}"
        try:
            result = adapter.run(args, self.eng.ctx)
        except Exception as exc:  # noqa: BLE001 - 探针异常按失败处理（fail-closed）
            self.eng.audit.record(f"verify:{item_id}", args, ok=False,
                                  note=f"verify 探针异常: {exc}")
            return False, f"verify 探针异常: {exc}"
        digest = self._verify_search_text(result)
        ok = expect in digest
        if not ok:
            # 宽松匹配：去引号与空白后比较。HTTP 适配器响应体在 data["body"]，
            # 规划者常把 expect 写成 correct:true / "correct":true 两种形态，
            # 而原始响应是 {"correct":true}——只做 JSON 串子串匹配必然落空。
            compact_expect = re.sub(r'["\s]', "", expect)
            compact_digest = re.sub(r'["\s]', "", digest)
            ok = bool(compact_expect) and compact_expect in compact_digest
        self.eng.audit.record(f"verify:{item_id}", args, ok=ok, note=digest[:200])
        return ok, f"verify{'通过' if ok else '未过'}: {digest[:200]}"

    @staticmethod
    def _verify_search_text(result) -> str:
        """verify 探针搜索文本：summary + data 原始字符串值 + JSON 串。

        不能只做 json.dumps(data)：HTTP 适配器的响应体放在 data["body"] 字符串里，
        json.dumps 会把其中的引号转义（{"correct":true} → {\\"correct\\":true}），
        导致 expect="\\"correct\\":true" 永远匹配不上。因此同时拼接 data 中所有
        原始字符串值（递归）与 JSON 串。
        """
        parts = [result.summary or ""]

        def add(value) -> None:
            if isinstance(value, str):
                parts.append(value)
            elif isinstance(value, dict):
                for v in value.values():
                    add(v)
            elif isinstance(value, (list, tuple)):
                for v in value:
                    add(v)

        add(result.data or {})
        parts.append(json.dumps(result.data or {}, ensure_ascii=False, default=str))
        return "\n".join(parts)

    @staticmethod
    def _evaluate_result(reported: str | None, digest_parts: list) -> bool:
        """BUG-11：判定来源优先级——工具上报为权威，文本标记降级为遗留兜底。

        report-result 工具调用遵从率≈100%（长总结场景文本末行标记遵从率极低，
        优质侦察工作因忘打标记被 fail-closed 误杀）。worker 未走工具上报时
        才回退 _claimed_success 的 [RESULT: 成功] 文本解析（老 worker/降级路径）。
        """
        if reported is not None:
            return reported == "成功"
        return Engine._claimed_success(digest_parts)

    @staticmethod
    def _claimed_success(digest_parts: list) -> bool:
        """BUG-09：完成判定验证结果，不是动作量。

        worker 诚实报告失败（动手但被拒）或忘打标记 → 一律按失败处理
        （fail-closed）→ blocked → 规划者换路重派。只有总结末段带
        [RESULT: 成功] 标记且有过真实动作才记 done——标记协议由
        WORKER_SYSTEM 规则 6 约定，"确认无此漏洞"类侦察结论也属成功。
        """
        if not digest_parts:
            return False
        return bool(re.search(r"\[RESULT:\s*成功\]", digest_parts[-1]))

    def _intent_produced(self, intent: dict, real_calls: int = 0) -> bool:
        """意图是否有真实产出（BUG-08：完成是验证状态，不是叙事状态）。

        旧实现 `return bool(intent)` 恒真——worker 只输出总结文本即可换 done
        （实验实录：三个阶段自述完成、平台 0/3）。现在 done 要求本意图
        实际调用过真实适配器（search-traces/blackboard-note 不算）；纯叙事
        无动作 → not produced → blocked → 规划者可重派（intent_id 已释放）。
        """
        return real_calls > 0

    @staticmethod
    def _tool_content_json(payload: dict) -> str:
        return tool_content_json(payload)

    def _print_summary(self) -> None:
        cov = self.eng.assets.coverage()
        print(f"[engine] 结束：步数 {self._steps}/{self.max_total_steps}，"
              f"资产 {cov['total']}(测 {cov['tested']})，发现 {len(self.eng.ledger.findings)} 项")
        print(f"[engine] todolist:\n{self.todolist.summary()}")
        print(f"[engine] 台账:\n{self.eng.ledger.summary()}")
