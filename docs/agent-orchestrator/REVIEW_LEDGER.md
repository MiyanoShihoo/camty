# REVIEW_LEDGER — 独立评审发现与处置

## Round 1 — review-a-router.md（patch incorrect：1 High, 11 Medium）

| 级别 | 发现 | 处置 |
| --- | --- | --- |
| High | `_iter_sse` 流中 ConnectionReset/IncompleteRead/OSError 未转 LLMError，绕过 chat() 熔断/切换/记账 | 已修（E） |
| Medium | `"error": null` 误判为错误 | 已修（E） |
| Medium | Responses slot 键混用 item_id/output_index | 已修（E） |
| Medium | response.completed 回退过窄 | 已修（E） |
| Medium | [DONE]/response.incomplete 语义 | 已修（E） |
| Medium | finish_reason 后仍累加 / 多 choice | 已修（E） |
| Medium | 畸形 SSE 帧抛原始异常 | 已修（E） |
| Medium | 非 SSE JSON 响应无回退 | 已修（E） |
| Medium | Anthropic start input 丢弃 / delta-before-start | 已修（E） |
| Medium | 测试虚假信心/覆盖缺口 | 已补（E） |
| Low | output_item.done call_id 兜底、排序、多行 data、BOM、Anthropic 非流式 input | 已修（E） |

## Round 1 — review-b-engine.md（patch incorrect：1 Critical, 2 High, 6 Medium）

| 级别 | 发现 | 处置 |
| --- | --- | --- |
| Critical | http-request 未校验 scheme（file:// 绕过 scope） | 已修（D）：仅允许 http/https + hostname 非空 |
| High | evidence-read 默认结果被 `_TRUNC_STRING_LIMIT=1000` 二次砍到 ~1065 字符 | 已修（D）：默认 limit 8000 + 字符串阈值 8000 对齐 |
| High | http-request 未捕获 Request 构造异常与负 timeout | 已修（D）：统一异常边界 + timeout 校验 |
| Medium | http-request 指纹路径缺响应头 | 遗留（记录于 task-d 报告） |
| Medium | 非法 env 值 import 崩溃 / 0 负值语义异常 | 已修（D）：`_env_int` 回退默认 + 下限 |
| Medium | reclaim_running 跨进程误伤/异常未兜底 | 部分修（D）：异常兜底；多进程锁列为遗留 |
| Medium | _state_lock 复合 TOCTOU | 遗留（当前调用图单线程规划，记录） |
| Medium | http-request header 控制字符/body 类型/max_body 校验 | 已修（D） |
| Medium | tool_content_json 边界/深层递归/性能 | 部分修/记录（D 报告） |
| Low | retester 未委托截断 / 提示词陈旧反例 | 已修（D） |
