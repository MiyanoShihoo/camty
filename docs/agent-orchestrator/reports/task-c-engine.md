# Task C — 引擎状态机与结果截断修复

## 改动
- **C1 工具结果结构合法截断**
  - `camty/agent/runner.py`：`TOOL_RESULT_LIMIT` 改为可配置（`CAMTY_TOOL_RESULT_LIMIT`，默认 16000）；新增共享 `tool_content_json(payload, limit=None)`，先递归收缩长字符串（1000 字符 + `…[truncated N chars; use evidence-read with path in evidence]`）与长列表（50 项），仍超限时返回合法 JSON 信封（`_truncated` / `original_chars` / `evidence` / `hint` / `summary` / `preview`），并二分控制 preview 使总长不超过 limit；极小 limit 下仍保证合法 JSON。
  - `AgentRunner._tool_content` 与 `Engine._tool_content_json` 均委托该共享函数；`retester.py` 未改。
- **C2 僵尸 running 意图回收**
  - `camty/agent/explore.py`：`ExplorationGraph.reclaim_running()` 将 `kind=="intent" && status=="running"` 节点经 `db.update_exploration_status` 改回 `pending` 并 flush，返回回收数量。
  - `camty/agent/engine.py`：`Engine.run()` 开头调用并打印 `[engine] 回收 N 个遗留 running 意图`；原 todolist item 的 `intent_id` 不变，回收后由 `_drain_workers` 直接认领执行。
- **C3 预算可配与并发安全**
  - `PER_INTENT_STEPS` / `MAX_RESPAWN` 支持 `CAMTY_PER_INTENT_STEPS` / `CAMTY_MAX_RESPAWN`，默认仍为 12 / 2。
  - `Engine.__init__` 新增 `_state_lock`；`_bump_steps()` 保护两处 `_steps` 自增；`_claim_model_error_retry()` 原子完成 `_model_error_retries` 读取-判断-自增；`_spawn_counts` / `_rearm_counts` 读写更新放入锁内，锁内不调用外部或阻塞代码。
- **测试**
  - `tests/test_engine_fixes.py` 追加：`TestToolResultTruncation`、`TestReclaimRunningIntents`、`TestConfigurableBudgetConstants`、`TestEngineStateLock`。

## 验证
```
python -m pytest tests/test_engine.py tests/test_engine_fixes.py tests/test_artex_port.py tests/test_planner.py -q
136 passed in 58.95s
```

## 遗留风险
- 截断上限按字符数（`len(str)`）计算，与既有实现一致；极小 limit 下信封可能退化为 `{"_truncated": true}`，仅保证合法 JSON。
- 环境变量覆盖常量未做 reload 测试（避免模块级全局副作用），仅验证默认值与环境变量读取实现。
