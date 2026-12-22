# TASKS — 本轮任务台账

| ID | 任务 | 负责 | 文件 | 状态 |
| --- | --- | --- | --- | --- |
| A | LLM 路由加固（流完整性/安全解析/流式覆盖） | 子智能体 A | camty/llm/router.py, tests/test_platform.py | done |
| B | 通用工具 http-request / evidence-read | 子智能体 B | camty/adapters/http_request.py, evidence_read.py, registry.py, tests/test_upgrades.py | done |
| C | 引擎截断/僵尸回收/预算可配/并发锁 | 子智能体 C | camty/agent/engine.py, runner.py, explore.py, tests/test_engine_fixes.py | done |
| R-A | 独立评审：LLM 路由 | reviewer A | docs/agent-orchestrator/reviews/review-a-router.md | done（1 High + 11 Medium） |
| R-B | 独立评审：适配器/引擎 | reviewer B | docs/agent-orchestrator/reviews/review-b-engine.md | done（1 Critical + 2 High + 6 Medium） |
| D | 修复 review-b 发现 | 子智能体 D | http_request/evidence_read/runner/engine/explore/retester + tests | done（180 passed 定向） |
| E | 修复 review-a 发现 | 子智能体 E | camty/llm/router.py, tests/test_platform.py | done（75+24+3 passed 定向） |
| F | 系统 Chrome 回退 | 编排者 | camty/adapters/browser.py | done（实测可用） |
| V | 全量回归 + README 计数 + 打包 | 编排者 | README*.md, dist/ | done（532 passed，pyz 21.3MB） |
| X | 考场：DeepSeek-V4.1-Flash-1214 + Camty 自适应引擎 | Camty 引擎 | engagements/bscp_exam_ds_20261221_01/ | running |
