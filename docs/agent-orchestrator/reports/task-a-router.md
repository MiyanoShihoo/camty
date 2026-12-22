# Task A 报告 — LLM 路由加固

## 改动文件
- `camty/llm/router.py`
- `tests/test_platform.py`

## 实现内容

### A1 工具参数 JSON 安全解析
- 新增 `_parse_tool_arguments(raw)`：`None`/空串返回 `{}`；`dict` 原样返回；bytes 先解码；JSON 解析失败或结果非 `dict` 时打印一条简短 warning 并返回 `{}`。
- `_chat_openai` 与 `_parse_responses_output` 均改用该辅助函数，畸形/截断/数组/标量参数不再抛异常导致 worker 意图失败。
- 新增 `_apply_stream_usage(usage, raw)` 统一合并流式 usage（anthropic `input_tokens`/`output_tokens` 与 openai `prompt_tokens`/`completion_tokens`）。

### A2 `_post_stream` 流完整性校验
- 抽出统一 SSE 读取器 `_iter_sse(url, headers, payload, timeout)`：保持单次读超时 `min(95s, timeout)`、总 deadline、HTTP/URLError/TimeoutError 到 `LLMError` 的原有映射与消息（"流式请求超时"）。
- `_post_stream` 现要求流结束前见过 `data: [DONE]` 或任一 choice 的非空 `finish_reason`，否则抛 `LLMError("流式响应不完整：未收到 [DONE] 或 finish_reason（可能被提前掐断）")`。
- 保持 `[DONE]` 后不再入账（break），error 块仍即抛，usage 仍记账。

### A3 anthropic / responses 协议 SSE 流式
- `_chat_anthropic`：`LLM_STREAM` 开时走 `_chat_anthropic_stream`，payload 注入 `"stream": true`，HTTP 头保持 `x-api-key` / `anthropic-version`；解析 `message_start`（usage）、`content_block_start`（text / tool_use 的 id/name）、`content_block_delta`（`text_delta` / `input_json_delta`）、`message_delta`（usage）、`message_stop`（结束）；未见 `message_stop` 抛 `LLMError`。
- `_chat_responses`：`LLM_STREAM` 开时走 `_chat_responses_stream`，注入 `"stream": true`，HTTP 头保持 `Authorization`；解析 `response.output_text.delta`、`response.function_call_arguments.delta`、`response.output_item.added/done`（function_call 的 call_id/name/arguments）、`response.completed`（usage，并在无增量事件时回退解析 response output）；未见 `response.completed` 抛 `LLMError`。
- 两条流式路径返回值与非流式同构：`{"content": str, "tool_calls": [{"id", "name", "arguments": dict}], "usage": {"prompt_tokens", "completion_tokens"}}`。
- `LLM_STREAM=0` 时两协议仍走原 `_post` 非流式路径。

## 测试
- `tests/test_platform.py` 新增：
  - `TestStreamPost.test_sse_truncated_stream_raises`、`test_sse_finish_reason_accepts_eof`
  - `TestToolArgumentParsing`（helper 多形态 + openai/responses 畸形参数降级）
  - `TestProtocolStreaming`（anthropic/responses 流式拼装、截断报错、`LLM_STREAM=False` 回退非流式）
  - 原 `TestResponsesProtocol.test_chat_responses_mocked` 显式固定 `LLM_STREAM=False`，因 A3 起 responses 默认走 SSE。
- 结果：
  - `python -m pytest tests/test_platform.py -q` → **44 passed**
  - `python -m pytest tests/test_vault_fallback.py tests/test_planner.py -q` → **19 passed**
  - 额外回归：`python -m pytest tests/test_panel.py tests/test_hygiene.py -q` → **27 passed**

## 遗留风险 / 说明
- 流式路径仅走 urllib（与现有 `_post_stream` 一致），无 curl_cffi 指纹层，继续依赖真实 UA 头。
- 未对带 `event:` 行的 SSE 帧做显式合并，仅消费 `data:` 行；Anthropic/Responses 标准 SSE 事件均带 `data:` JSON，已覆盖。
- 未在真实上游验证 anthropic/responses 流式（无可用真实 key，按要求未读取 keys.json），单元测试基于 mock urlopen 与假 SSE 行。
