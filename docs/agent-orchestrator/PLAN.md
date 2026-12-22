# PLAN（AUTO_FROZEN）— Camty 引擎自主作战能力修复

## 目标

把 2026-12-21 代码审计中「拖垮自主作战」的 P0/P1 项落地为可测修复。

## 非目标

- 不做完整事件驱动引擎重写（ARTEX debounce 事件循环）——高风险架构改动，另轮评估。
- 不做完整 LLM compaction——先保留 transcript 截断，待 planner 可见性修复后评估。
- 不做外部发布/提交/推送。

## 任务拆分（文件不重叠）

### A. LLM 路由加固 — `camty/llm/router.py`, `tests/test_platform.py`
- A1 `_chat_openai` / `_parse_responses_output` 的工具参数 JSON 安全解析（畸形/截断不抛异常）。
- A2 `_post_stream` 完整性校验：流结束必须见到 `[DONE]` 或 `finish_reason`，否则 `LLMError`（防半截输出当完整响应）。
- A3 anthropic / responses 协议的流式路径覆盖（`LLM_STREAM` 开时生效，含单元测试）。

### B. 通用工具面 — 新增 `camty/adapters/http_request.py`, `camty/adapters/evidence_read.py`; `camty/adapters/registry.py`; `tests/test_upgrades.py`
- B1 `http-request`：任意 method/url/headers/body/timeout，scope 校验 + 审计 + 证据落盘，Chrome 指纹优先回退 urllib。
- B2 `evidence-read`：按路径/偏移读证据全文，限制在 evidence_dir 内（防穿越）。
- B3 注册进 REGISTRY；遵守适配器完整性测试（name/description/schema）。

### C. 引擎状态机与结果截断 — `camty/agent/engine.py`, `camty/agent/runner.py`, `camty/agent/explore.py`, `tests/test_engine_fixes.py`
- C1 `TOOL_RESULT_LIMIT` 可配置（`CAMTY_TOOL_RESULT_LIMIT`，默认提高）并改为结构合法截断（共享 helper，不再切 JSON 中间）。
- C2 启动时回收 stale `running` 意图（重新入队 pending），防僵尸卡死。
- C3 `PER_INTENT_STEPS` / `MAX_RESPAWN` 支持环境变量配置；`_steps` 与 `_model_error_retries` 等并发访问加锁。

## 验收标准

- 各模块新增测试覆盖上述行为并全绿；全量回归通过。
- 独立评审（fresh reviewer）无 Critical/High。
- 不引入敏感文件、不改变既有适配器/引擎的默认语义（除明确修复项）。
