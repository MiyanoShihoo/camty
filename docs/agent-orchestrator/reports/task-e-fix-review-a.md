# Task E — 修复 Review A（LLM 路由加固）报告

范围：仅修改 `camty/llm/router.py` 与 `tests/test_platform.py`。未触碰 `engagements/`、未读 `keys*.json`、未重启/终止进程、未 git commit。

验证结果：
- `python -m pytest tests/test_platform.py tests/test_vault_fallback.py -q` → 75 passed（基线 50 项 + 新增 25 项）
- `python -m pytest tests/test_platform.py -q` → 69 passed
- `python -m pytest tests/test_panel.py -q` → 24 passed（无回归）
- `python -m pytest tests/test_hygiene.py -q` → 3 passed（套件数守卫、盘符守卫通过；未新建测试文件）

## 逐条修复

### 1. [High] `_iter_sse` 流中读取异常转 `LLMError`
- 在 `_iter_sse` 的 `urlopen`/迭代路径补充捕获：`http.client.HTTPException` → `LLMError("流式响应中断: …")`；`OSError`（含 `ssl.SSLError`、`ConnectionResetError`、`IncompleteRead` 以外的 broken pipe）→ `LLMError("网络错误: …")`。
- 捕获顺序：`HTTPError` / `URLError` / `TimeoutError` 在前，保留更具体消息；新增的通用异常在后。
- `_is_infra_error` 增加 `"流式响应中断"` 关键词，确保 `chat()` 的瞬态分类、熔断、候选切换、失败 usage 记账生效。
- 测试：`test_sse_midstream_network_errors_become_llm_error`（ConnectionResetError / OSError / ssl.SSLError / IncompleteRead / RemoteDisconnected）；`test_chat_switches_candidate_on_midstream_reset`（主候选流中重置 → 切 backup、usage 记 main 失败 + backup 成功、breaker fails=1）。

### 2. [Medium] `"error": null` 误判
- `_assemble_openai_stream` 改为 `err = chunk.get("error"); if err:` 仅在真值时抛 `LLMError`。
- 测试：`test_sse_error_null_is_not_error`（`"error":null` 正常帧成功；原有 `test_sse_error_chunk_raises` 仍验证真实 error 抛错）。

### 3. [Medium] Responses 槽位键混用
- `_assemble_responses_stream` 重写槽位表：`item_id`/`call_id` 为第一优先键，`output_index` 仅兜底；维护 `item_keys` / `call_keys` / `index_keys` 映射；added/done/delta 共享同一槽位查找 `lookup()`，同 `output_index` 不同 `item_id` 时另建槽，不覆盖。
- 最终过滤 `id` 与 `name` 均为空的槽位，避免空 tool_calls。
- 测试：`test_responses_delta_before_added_no_output_index`、`test_responses_same_output_index_different_item_id`，并修正原有 `test_responses_stream_assembly`（done 不再携带 arguments）验证 delta 拼接。

### 4. [Medium] `response.completed` 回退过窄
- `response.completed` 始终解析 `response.output`：`merge_from_output()` 在无增量正文时补全正文；function_call 按 call_id/item_id 匹配已有槽位，补全缺失的 id/name/arguments；空槽由 completed 填充；仅 completed（无增量事件）也能得到完整结果。
- 测试：`test_responses_text_delta_with_completed_call`、`test_responses_added_empty_slot_with_completed`、`test_responses_completed_only`。

### 5. [Medium] Responses `[DONE]` / `response.incomplete`
- 显式处理 `response.incomplete`：抛出 `LLMError("流式响应不完整：上游返回 response.incomplete…")`（带 incomplete_details reason）。
- `[DONE]` 语义：已见 `response.completed` 或已有输出内容 + `[DONE]` 视为正常结束；无任何输出且无 completed 的单独 `[DONE]` 仍报不完整，避免把截断误判为完整。
- 测试：`test_responses_incomplete_raises`、`test_responses_done_without_completed`。

### 6. [Medium] finish_reason 后仍累加
- `_assemble_openai_stream` 引入 `terminal_seen`：任一 choice 出现 `finish_reason` 后置位，之后忽略 `delta.content` 与 `tool_calls`，但继续解析 `usage`（usage 帧位于 finish_reason 后）。
- 遍历所有 choices 判断 `finish_reason`；正文/工具增量只取主 choice（`index` 缺省或为 0）。
- 测试：`test_sse_finish_reason_ignores_later_content_keeps_usage`、`test_sse_multi_choice_finish_reason`。

### 7. [Medium] 畸形 SSE 帧鲁棒性
- 三协议均校验：JSON 解析结果必须为 `dict`（非 dict 跳过）；OpenAI `choices` 必须为 `list`、元素为 `dict`；`delta.content` 必须为 `str`；`tool_calls` 非 list 跳过；`index` 用 `_safe_int` 统一 int 兜底（无效 index 按列表位置兜底）。
- Anthropic/Responses 检查 `message`/`content_block`/`delta`/`item`/`response` 的类型，不抛 `AttributeError`/`TypeError`/`KeyError`。
- 新增辅助 `_safe_int`、`_opt_int`。`_parse_responses_output` 也做防御性类型检查。
- 测试：三协议各补畸形帧用例——`test_sse_malformed_frames_are_safe`、`test_responses_malformed_frames_are_safe`、`test_anthropic_malformed_frames_are_safe`。

### 8. [Medium] 非 SSE JSON 响应处理
- `_iter_sse` 检查 `Content-Type`：`application/json`/`text/json` 时读取 body 抛 `_NonSSEError`（`LLMError` 子类）；无 Content-Type 但首行以 `{` 开头也按非 SSE 处理。
- 三个流式入口（`_post_stream` / `_chat_anthropic_stream` / `_chat_responses_stream`）捕获 `_NonSSEError` 后回退非流式 JSON 解析；非法 JSON/非对象/带 error 给明确 `LLMError`。
- 测试：`test_sse_non_stream_json_falls_back`（含 Content-Type 与无头首行 `{` 两种形态）、`test_responses_non_stream_json_fallback`、`test_anthropic_non_stream_json_fallback`。

### 9. [Medium] Anthropic `content_block_start` input 与 delta-before-start
- `content_block_start` 若 `input` 为非空 dict，序列化为初始 arguments；若随后来 `input_json_delta`，丢弃初始回退值并改用 delta 拼接（策略一致：delta 权威，start input 为无 delta 时回退）。
- delta 先到创建槽位后，start 到达只补 `id`/`name`，保留已累积 arguments，不清空。
- 最终过滤 `id` 与 `name` 均为空的孤儿槽位。
- 测试：`test_anthropic_start_input_and_delta_before_start`、`test_anthropic_orphan_delta_slot_filtered`。

### 10. [Low] 杂项
- Responses `output_item.done` 缺 `call_id` 时用 `item.id` 兜底（`merge_call` 已支持），最终按 `output_index` 排序（无 index 保持插入顺序）。
- `_iter_sse` 按 SSE 规范缓冲事件：多行 `data:` 以 `\n` 拼接、`:` 注释忽略、空行分帧、`event:`/`id:` 等忽略；兼容逐行不空行分帧的网关（数据为完整 JSON 或 `[DONE]` 时立即产出）。
- `_parse_tool_arguments` 去 BOM（`\ufeff`）；Anthropic 非流式 `tool_use.input` 改走 `_parse_tool_arguments`。
- 测试：`test_sse_multiline_data_comments_empty_frames`、`test_anthropic_non_stream_string_input_uses_helper`、`test_helper_variants` 补 BOM/bytes/bytearray/非法 UTF-8/True/0/list。

### 11. 测试质量修复
- `test_responses_stream_assembly` 的 `output_item.done` 移除 `arguments`，使结果只能由 delta 拼接得到。
- 补 `HTTPError`/`URLError`/`TimeoutError` 映射测试（`test_sse_open_errors_mapping`）。
- 补流式路径畸形 arguments 降级测试：`test_openai_stream_malformed_arguments_degrade`、`test_responses_malformed_arguments_stream_degrade`、Anthropic 畸形项见 `test_anthropic_malformed_frames_are_safe`。
- 保留全部现有测试语义，未删除既有用例。

## 遗留项 / 说明
- 未修改 `_chat_anthropic_stream` 中 start 自带的 `input` 与随后 delta 同时出现且 delta 为部分片段（非完整 JSON）的极端兼容场景；当前策略是 delta 出现即替换 start 回退值，标准协议下 delta 即完整 JSON，符合预期。
- 未处理 review 中“风格建议”类条目（如 `LLM_STREAM` 运行时读取、warning 限频、docstring 日期），不属于本次真实 bug 修复范围。
- `tests/test_panel.py` 依赖本机运行环境，本次 24 项全过，未触碰运行中的考场引擎与任何 engagements 文件。
