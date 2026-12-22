# Review — Task A：LLM 路由加固（SSE 流式 / 工具参数安全解析）

评审对象：`camty/llm/router.py`、`tests/test_platform.py`（相对 HEAD 的未提交改动，含此前已有的 openai SSE 补丁）。
评审方式：静态阅读 + 独立小型 Python 片段验证解析/流拼装逻辑（未读 keys*.json，未修改任何源码，未运行全量测试）。

## 结论

**patch is incorrect**

存在 1 个 High（流中网络异常未转换为 `LLMError`，绕过 `chat()` 的故障切换/熔断/记账）以及若干 Medium 真实 bug 与测试虚假信心。A 报告声称的“HTTP/网络/超时错误统一转 LLMError”“任一 choice 的 finish_reason 即可判定完整”“responses completed 回退”与实际实现存在偏差。无 Critical。

---

## Findings（真实 bug）

### [High] `_iter_sse` 未捕获流中读取异常，`ConnectionResetError` / `IncompleteRead` / `OSError` 原样逃逸
- 位置：`camty/llm/router.py:557-587`（`try` 内 `for raw_line in resp` 在 574 行；仅捕获 581-587 的 `HTTPError` / `URLError` / `TimeoutError`）；调用方 `chat()` 只在 `camty/llm/router.py:467` 捕获 `LLMError`。
- 问题/反例：流建立后中途被代理/源站掐断时，`http.client.HTTPResponse` 迭代通常抛 `ConnectionResetError`、`http.client.RemoteDisconnected`、`http.client.IncompleteRead`（`HTTPException` 子类）或 `OSError`（broken pipe、`ssl.SSLError`）。这些都不是 `URLError`/`TimeoutError`，会从生成器直接穿出：
  - 已用独立脚本验证：迭代中分别抛 `ConnectionResetError("reset")`、`http.client.IncompleteRead(b"par")`、`OSError("broken pipe")` 时，`_post_stream` 均抛出原始异常，不产生 `LLMError`。
  - 触发场景：SSE 流读到一半网络断开（实战中比“干净 EOF”更常见）。结果：`chat()` 不会记录失败 usage、不会 `_trip_breaker`、不会切换候选；`_chat_with_retry` 只能按普通 Exception 重试一次，`runner.py:404` 等路径可能直接把原始异常抛到线程外层，违背 `chat()` 的池化韧性语义。
- 建议修复：在 `_iter_sse` 的读取路径增加 `except OSError as exc: raise LLMError(f"网络错误: {exc}") from exc` 与 `except http.client.HTTPException as exc: raise LLMError(f"流式响应中断: {exc}") from exc`（注意放在 `HTTPError`/`URLError`/`TimeoutError` 之后，避免覆盖更具体消息；`ssl.SSLError` 属 `OSError`）。或者对 `for raw_line in resp` 单独包一层并统一转为 `LLMError`。
- 验证方式：新增测试用 `_FakeSSE` 在 yield 一行后抛 `ConnectionResetError` / `IncompleteRead` / `OSError`，断言 `LLMError` 且消息含“网络错误/流式响应中断”；再加 `chat()` 级测试：主候选流中重置应触发候选切换且 usage 记一次失败。

### [Medium] `_post_stream` 把 `"error": null` 当成错误，导致合法流全部失败
- 位置：`camty/llm/router.py:611-612`（`if "error" in chunk:`）。
- 问题/反例：部分 OpenAI 兼容网关在每个 chunk 里带 `"error": null`。例如：
  `data: {"choices":[{"delta":{"content":"hi"}}],"error":null}` → `"error" in chunk` 为 True，直接抛 `LLMError("上游流式错误: None")`。而 `{"error": {"message": ...}}` 才是真实错误。触发场景：任何在正常帧中固定输出 `"error": null` 的兼容端（流式全挂，非流式不受影响）。
- 建议修复：`err = chunk.get("error"); if err: raise LLMError(...)`（若担心 `{}`，用 `if err is not None and err != {}`）。
- 验证方式：测试加入 `"error":null` 的正常帧应成功拼装；`{"error":{"message":"boom"}}` 仍抛 `LLMError`。

### [Medium] Responses 流 `slot_for` 键混用 `output_index` 与 `item_id`，会产生重复/空工具调用
- 位置：`camty/llm/router.py:806-812`（`slot_for`）、`828-835`（delta）、`836-847`（added）。
- 问题/反例：已用独立脚本验证：
  - 事件顺序为非标准但网关可能出现的 `function_call_arguments.delta(item_id="fc_1", 无 output_index)` 在前，`output_item.added(output_index=0, item.id="fc_1", call_id="call_1", name="f")` 在后，返回两个 tool_call：一个 `{id:"", name:"", arguments:{a:1}}`，另一个 `{id:"call_1", name:"f", arguments:{}}`。原因是 delta 键为 `"fc_1"`，added 因带 `output_index` 使用键 `0`，`by_item_id` 没有把已存在槽位合并。
  - 两个不同 `item_id` 复用同一 `output_index` 时（脚本验证）第二个 added 覆盖槽位 id/name，两次 delta 拼接到同一 arguments，`{"a":1}{"b":2}` 解析失败退化为 `{}`，最终只返回一个错误工具调用。
  - 触发场景：兼容网关省略 `output_index`、事件乱序、或把多个 item 放在同一 output_index。标准 OpenAI 事件有唯一 output_index，故线上不必然触发，但解析器对畸形/兼容流过于脆弱。
- 建议修复：以 `item_id`/`call_id` 为第一优先键，`output_index` 仅作无 item_id 时兜底；added/done/delta 三者统一键空间，并在 added 时若 item_id 已有槽位则复用而不是新建；不要用 `dict(event)` 改副本后仍传 `item_id` 造成二次建槽。
- 验证方式：补充“delta 先于 added”“added 无 output_index、delta 带 output_index”“同 output_index 不同 item_id”三组序列化测试，断言只产生正确数量的 tool_calls，且 id/name/arguments 完整。

### [Medium] Responses `response.completed` 回退被任何增量内容或空槽位阻断，可能丢失工具调用或保留半截参数
- 位置：`camty/llm/router.py:862-873`（条件 `if not content_parts and not calls:`）。
- 问题/反例：
  1. 网关发送 `response.output_text.delta`（正文），但只在最终 `response.completed.response.output` 里给出完整 `function_call`（不发 `function_call_arguments.delta`）。此时 `content_parts` 非空，回退不执行，返回 `tool_calls=[]`，worker 会误以为模型只输出了文本而结束意图。
  2. 若此前 `response.output_item.added` 创建了一个空 `function_call` 槽位（`calls` 非空但 arguments 为空），completed 中的完整 output 同样不会合并，返回 `{id:"", name:"", arguments:{}}` 或缺失参数。
  3. `response.completed` 也可能只补全部分 item，当前实现要么全量覆盖（只在两者都空时），要么全不信，没有按 item 合并。
- 建议修复：在 `response.completed` 时始终解析 `response.output`，对 `content_parts` 为空则补正文；对每个 `function_call` 按 `call_id`/`id` 查找已有槽位，若已有槽位缺 name/id/arguments 则补全；若没有任何增量事件则整体采用 completed 解析结果（而不是仅 `not content_parts and not calls`）。
- 验证方式：新增测试“text delta + completed 中 function_call”“added 空槽 + completed 完整调用”“空流仅 completed”，断言 content 与 tool_calls 均完整且不重复。

### [Medium] 网关忽略 `stream:true` 返回普通 JSON 时，流式路径必然失败且无自动回退
- 位置：`camty/llm/router.py:573-580`（`_iter_sse` 只消费 `data:` 行）、`590-634`（`_post_stream` 未见结束标记即报不完整）；`camty/llm/router.py:689-691`、`781-783`。
- 问题/反例：某些 OpenAI/Responses/Anthropic 兼容端不支持流式或忽略 `stream` 参数，返回 `Content-Type: application/json` 的完整 JSON body（单行 `{"choices":[...]}`，无 `data:` 前缀）。`_iter_sse` 会跳过该行，生成器空迭代，`_post_stream` 抛 `LLMError("流式响应不完整...")`；anthropic/responses 同样以缺少终止事件失败。非流式原本可用，开启默认流式后这些 provider 全部不可用（只能全局设 `CAMTY_LLM_STREAM=0`）。
- 建议修复：在 `_iter_sse` 打开响应后检查 `Content-Type`，若为 `application/json`（或首个非空行以 `{` 开头）按非流式 body 返回/抛出明确的可回退信号；或让 `_post_stream`/协议流式函数在检测到非 SSE 响应时回退到原 `_post` 非流式解析。至少应给出“上游未按 SSE 返回”的明确错误，避免误判为被掐断。
- 验证方式：mock `urlopen` 返回单行 JSON（无 `data:`）时断言走非流式解析或抛出明确可识别错误，并按预期触发回退/候选切换。

### [Medium] `_post_stream` 在 `finish_reason` 之后仍继续累加正文/工具增量，与文档“视为流正常结束”不一致
- 位置：`camty/llm/router.py:593-595` 文档 vs `camty/llm/router.py:618-632` 实现。
- 问题/反例：已用独立脚本验证：`delta:"A", finish_reason:null` → `delta:"B", finish_reason:"stop"` → `delta:"C"`（无 `[DONE]`、直接 EOF）时，返回正文为 `"ABC"`，`finish_reason` 后的 `"C"` 仍被计入；实现只置 `saw_finish=True` 而不停止内容累加。另一边，`test_sse_finish_reason_accepts_eof` 仅覆盖“finish_reason 后 EOF”，未覆盖 finish_reason 后还有帧。需要保留 finish_reason 之后 usage 帧的读取（OpenAI 开启 `include_usage` 时 usage 帧在 finish_reason 后、`choices` 为空），所以不能简单 `break`；但应忽略 `saw_finish` 之后的 content/tool_calls delta，或在检测到 finish_reason 后只继续提取 usage/等待 `[DONE]`。同时 `saw_finish` 只看 `choices[0]`，多 choice 时与 A 报告“任一 choice 的非空 finish_reason”不符。
- 建议修复：引入 `terminal_seen` 后跳过 `delta.content` 与 `delta.tool_calls` 累加（继续读取 usage）；或明确文档说明“finish_reason 仅作为完整性信号，仍消费其后 usage”。若支持多 choice，遍历所有 choices 判断 finish_reason，并明确只取 choice index 0 的文本。
- 验证方式：新增“finish_reason 后带正文帧 + usage 帧 + [DONE]”测试，断言后续正文不入账且 usage 正确捕获；新增多 choice 顺序/交错测试。

### [Medium] 响应流解析假设每个 JSON 帧都是 dict、choices 都是 dict 列表，畸形帧抛原始异常而非 `LLMError`
- 位置：`camty/llm/router.py:608-620`（`chunk = json.loads(data)` 后直接 `"error" in chunk`、`chunk.get`、`choices[0].get`）；`camty/llm/router.py:720-733`（`event.get`）；`camty/llm/router.py:817-833`（`event.get`）。
- 问题/反例：上游/代理发送 `data: []`、`data: "ping"`、`data: {"choices": "oops"}` 或 `data: {"choices":[null]}` 时，`json.loads` 成功但后续 `.get`/下标触发 `AttributeError`/`TypeError`/`KeyError`（原始异常，同样绕过 `chat()` 的 `LLMError` 处理）；`delta.content` 为 list 时 `"".join(content_parts)` 抛 `TypeError`（已用脚本验证 list content 触发 `TypeError: sequence item 0: expected str instance, list found`）。另外 OpenAI `tool_calls` 的 `index` 混有 `None`/字符串/int 时 `sorted(tool_calls.items())` 会抛 `TypeError`。
- 建议修复：解析后校验 `isinstance(chunk, dict)` 与 `isinstance(choices, list)`，非 dict 的 chunk 跳过或抛 `LLMError("上游流式帧格式异常")`；`index` 统一 `int` 转换并兜底 0；`content`/`arguments` 非 str 时用 `str()` 或忽略并告警。Anthropic/Responses 事件同样做 `isinstance(event, dict)` 校验。
- 验证方式：为三协议各补一组畸形帧测试（list/字符串/choices 非列表/choices 元素 null/index 混合类型），断言只抛 `LLMError` 或安全跳过，绝不抛 `AttributeError`/`TypeError`。

### [Medium] Responses 流 `[DONE]`/`response.incomplete` 处理与请求语义不完整
- 位置：`camty/llm/router.py:815-816`、`822-824`、`862-876`。
- 问题/反例：
  - 某些兼容网关在 `response.output_text.delta` 后只发 `data: [DONE]` 而不发 `response.completed`：代码遇到 `[DONE]` 直接 `break`，随后因 `saw_completed=False` 抛“未收到 response.completed”，把已完整输出的流判为截断。
  - Responses API 用 `response.incomplete`（例如 `max_output_tokens`/`content_filter` 导致输出不完整）作为终态事件；当前未识别，随后同样报“未收到 response.completed”，错误信息不可区分于网络掐断（fail-closed 本身可接受，但应明确分类并考虑是否把 `incomplete` 视为可返回的部分结果/明确错误）。
  - `response.failed` 已处理为 `LLMError`，但 `response.error` / `error` 事件仅在 `etype in ("error","response.failed")`；若网关使用 `event: error` 作为事件名但 data 是标准 `{"type":"error"}` 可被 `etype == "error"` 捕获，事件名不参与判定（依赖 data.type，符合标准）。
- 建议修复：明确协议兼容策略：`[DONE]` 在已见到 `response.completed`/`response.incomplete` 时正常结束；单独 `[DONE]` 是否接受可按是否有输出决定或保持严格并给出可识别错误；显式处理 `response.incomplete`（记录 status / 抛专用错误或返回带 incomplete 标记的结果）。同步在测试中覆盖。
- 验证方式：增加 `[DONE]` 无 completed（有 delta）、`response.incomplete`、`response.failed`、`response.error` 测试，断言行为与错误类型明确。

### [Medium] Anthropic 流忽略 `content_block_start` 中的 `input`，且 Delta-before-start 会造出无名空工具调用
- 位置：`camty/llm/router.py:730-738`、`748-750`。
- 问题/反例：
  - 标准 Anthropic 流式中 `content_block_start` 的 `tool_use` 带 `input: {}`，参数靠 `input_json_delta` 填充；但部分兼容网关/转换层会在 start 里直接给出完整 `input` 且不再发 delta（或只发部分 delta）。当前代码硬编码 `"arguments": ""`，完全丢弃 `block.get("input")`，最终工具参数退化为 `{}`。
  - 若 `input_json_delta` 先于 `content_block_start`（非标准），`blocks.setdefault` 创建 `id=""`、`name=""` 的槽位；之后 start 到达 `blocks[index] = {...}` 直接覆盖并丢掉已累积 arguments；若 start 永不到达，该空槽仍会被列入 `tool_calls`。
- 建议修复：start 时若 `block.get("input")` 是非空 dict，以 JSON 序列化作为初始 arguments（或作为“无 delta 时回退值”，避免与 delta 重复）；delta 创建槽位时保留已有槽位元数据，start 到达若已有同 index 槽位只补全 id/name 而不清空 arguments；对最终 id/name 为空的槽给出告警或丢弃。
- 验证方式：新增“start 带完整 input 无 delta”“delta 先于 start”“start 与 delta 同时存在”测试，断言 arguments 不被丢弃/重复，且不产生空工具调用。

### [Low] Responses `output_item.done` 缺少 `call_id` 时覆盖不到 `id`，且 `output_index` 顺序不保证
- 位置：`camty/llm/router.py:848-857`、`877-884`。
- 问题/反例：`output_item.done` 处理 function_call 时只 `if item.get("call_id")` 设置 `slot["id"]`，若 only `item["id"]`（部分网关只返回 `fc_xxx` 而不返回 `call_...`），且此前 added 也缺失，则 id 为空；`calls.values()` 按 insertion order 返回，若事件乱序（output_index 1 先到、0 后到），工具调用顺序与模型输出顺序不一致。标准 OpenAI 两项均存在且按顺序，风险较低。
- 建议修复：done 中 `slot["id"] = item.get("call_id") or item.get("id") or slot["id"]`；最终按 `output_index`（若存在）排序，否则保留 item_id 插入顺序。
- 验证方式：补 done-only、无 call_id、乱序 output_index 测试。

### [Low] SSE 多行 `data:` 与注释/空帧处理不完整
- 位置：`camty/llm/router.py:577-580`。
- 问题/反例：SSE 标准允许一个事件由多个 `data:` 行组成（按 `\n` 连接），也允许 `:` 注释与空行分帧；当前逐行独立产出，多行 JSON 被拆成多段、各自 `json.loads` 失败并跳过，最终报流不完整。OpenAI/Anthropic 标准输出均单行 data，故触发面有限；但代理或调试网关可能多行格式化。
- 建议修复：按 SSE 规范缓冲事件到空行，将多个 `data:` 行以 `\n` 拼接后再产出；至少当一行以 `{`/`[` 开头但无 `data:` 时给出兼容处理。
- 验证方式：补充多行 data 事件、注释行、空行分帧测试。

### [Low] `_parse_tool_arguments` 对 BOM / 非有限类型与调用点的边界遗漏
- 位置：`camty/llm/router.py:122-150`；调用点 `663`、`762`、`881`、`926`。
- 问题/反例：`str` 带 UTF-8 BOM（`"\ufeff{...}"`）时 `json.loads` 失败退化为 `{}`；`raw` 为非字符串/非 bytes/dict（如 list、int、bool）走打印 warning 返回 `{}`（行为符合“非 dict 空参数”但 warning 会频繁刷屏）；`raw` 是 `dict` 时直接返回原对象（调用方若后续修改会共享引用，当前未见修改），且不校验 dict 内容是否可 JSON 序列化。Anthropic 非流式路径 `block.get("input", {})` 未经过该 helper，若兼容网关在非流式 `input` 返回字符串，将把字符串当 arguments 传入下游（与流式路径行为不一致）。
- 建议修复：字符串先 `lstrip("\ufeff")` 再解析；非流式 Anthropic 也使用 `_parse_tool_arguments(block.get("input"))`；对频繁 warning 考虑限频或仅 debug 日志（风格层面）。
- 验证方式：补 BOM、非字符串类型、Anthropic 非流式 input 字符串测试。

---

## 测试质量与覆盖缺口（真实问题，非风格）

### [Medium] `test_responses_stream_assembly` 未真正验证 delta 拼接（虚假信心）
- 位置：`tests/test_platform.py:893-918`（`response.output_item.done` 带完整 `"arguments":"{\"domain\":\"x.com\"}"`）。
- 问题：`output_item.done` 会用完整 arguments 覆盖槽位；即使删除 `response.function_call_arguments.delta` 的拼接逻辑，该测试仍会通过。A 报告声称“tool_calls 拼装（id/name/arguments 拼接与 json 解析）”已覆盖，但该测试实际由 done 事件兜底。另外该用例未覆盖 `response.completed` 回退、无 output_index、多工具调用、error/failed。
- 建议：让 `output_item.done` 的 `arguments` 为空或省略，使测试只能通过 delta 拼接得到结果；另加 completed-only / text-delta+completed-call 测试（见上面 Medium 2、3）。

### [Medium] `_iter_sse` 的超时/HTTP 错误映射与 mid-stream 异常完全没测
- 位置：`tests/test_platform.py:705-713`（`test_sse_deadline_timeout`）。
- 问题：该用例只验证“deadline 检查”（`_FakeSSE` 的 sleep 在 yield 之前，触发的是 575 行总 deadline 分支），没有验证 `urlopen` 首次连接时 `HTTPError`/`URLError`/socket `TimeoutError` 到 `LLMError` 的映射，也没有验证读取中抛 `ConnectionResetError`/`IncompleteRead`/`OSError`。A 报告称“HTTP/网络/超时错误统一转 LLMError”，测试未支撑该断言，且实际存在上述 High 漏洞。
- 建议：为 `HTTPError(403/429)`、`URLError`、socket `TimeoutError`、`ConnectionResetError`、`IncompleteRead` 各写一条 `_post_stream`/`_iter_sse` 测试，断言 `LLMError` 消息与 `chat()` 的瞬态分类路径。

### [Medium] 解析失败集成测试只覆盖非流式 helper，未覆盖流式协议路径
- 位置：`tests/test_platform.py:791-822`；流式实现位于 `router.py:702-705`（anthropic 非流式未用 helper）、`758-763`、`877-882`。
- 问题：`test_openai_malformed_arguments_degrade` patch `_post` 走非流式 `_chat_openai` 后处理；`test_responses_malformed_arguments_degrade` 只调用 `_parse_responses_output`；都没有验证 `_post_stream` 组装出的 tool_calls 经 `_chat_openai` 后解析、也没有验证 Anthropic/Responses 流式路径里畸形 arguments 退化为 `{}`。若这些路径的调用点回归（例如把 `_parse_tool_arguments` 改回 `json.loads`），现有测试不会失败。
- 建议：为 `_chat_anthropic`（mock `urlopen` 流式 line + tools）和 `_chat_responses`/`_chat_openai` 各加一条畸形/截断/非 dict arguments 的完整 `router.chat()` 流式测试；helper 测试补 `bytes`/`bytearray`/非法 UTF-8/`True`/`0`/BOM 等输入（当前 `test_helper_variants` 未覆盖 bytes 分支，验证脚本已确认实现可用）。

### [Medium] 未覆盖的协议边界清单
- `tests/test_platform.py:666-942` 当前未覆盖：
  - 空流（零行）、仅 `event:`/注释行、仅 `[DONE]`、`[DONE]` 后带 usage/error、finish_reason 后紧跟 usage 帧（重要：不能错误地提前 break 丢 usage）、finish_reason 出现在非 `choices[0]`/多 choice 交错。
  - OpenAI 多个 tool_calls 不同 index 乱序、index 缺失/重复、字符串 index、多 choice、非 SSE JSON 响应（Content-Type application/json）。
  - Anthropic：`error` 事件（测试无）、无 `message_start`（usage 仅 message_delta）、`content_block_start` 非空 `input`/`text`、多个 tool_use 块交错、`input_json_delta` 畸形 JSON、`message_stop` 前只有 text/只有 tool。
  - Responses：`response.output_item.added` 与 delta 顺序互换、缺少 `output_index`/`item_id`、同 output_index 多 item、`response.output_item.done` 无 arguments 或只有 item id、`response.completed` 回退（output-only）、`response.failed`/`error` 事件、`response.incomplete`、`[DONE]` 无 completed。
  - 请求侧：未断言 streaming URL 路径（`/chat/completions` vs `/messages` vs `/responses`）、`anthropic-version` 头、`Content-Type`、`User-Agent` 真实 UA；`test_anthropic_stream_assembly`/`test_responses_stream_assembly` 只简单查了 `x-api-key`/`Authorization` 存在，不能防端点/头拼错。
  - `test_post_stream_kwarg_routes` 只验证 `_post` 把 payload 转给被 mock 的 `_post_stream`，未验证 `stream=False` 时不会误走 `_iter_sse`；现有 `test_chat_openai_stream_flag` 覆盖了 flag 转发，但非流式 URL/header 回归没有专门断言。

### [Low] 测试方法学问题
- `TestProtocolStreaming._router_for` 用 `LLMRouter.__new__` 构造，跳过 `__init__`；对 `usage` 使用 `MagicMock`，因此 `UsageLog.record` 的 token 数值写入没有被真实验证（仅断言返回的 `out["usage"]`）。可接受，但若目标是验证记账链路，应使用临时 `UsageLog` 并读取记录。
- 所有 SSE 测试直接 patch `urllib.request.urlopen`，未覆盖 `http_fp` 被流式路径绕过的行为差异（如果以后给流式加 `http_fp`，测试不会感知）。这是设计已知限制，不是当前失败。
- `test_chat_openai_stream_flag` 依赖环境未设置 `CAMTY_LLM_STREAM=0`（模块导入时的默认值），在设置该环境变量的 CI 中会失败；测试应显式 patch `LLM_STREAM` 初始值，避免环境耦合。

---

## 风格建议（非 bug）

- `LLM_STREAM` 在模块导入时读取一次（`router.py:51`）；运行中改 `os.environ` 不生效，且 `true/yes` 不识别。若需要运行时开关，可改为函数读取并只认 `"0"` 关闭；当前启动前设置 env 的生产用法可用。
- `_parse_tool_arguments` 对每次坏参数都 `print` 完整异常摘要，长交战会产生大量噪声；可限频或改 logging。
- `chat()` docstring 中“2026-12-06 补丁”与实际日期/代码历史不符，建议更新为准确日期或去掉具体日期。
- `_chat_responses_stream` 的 `slot_for` 用 `dict(event)` 复制事件只为覆盖 `output_index`，可读性差且引入键空间分叉；建议显式定义 `key = by_item_id.get(item_id) or event.get("output_index") or item_id` 并统一槽位合并逻辑。
- `_iter_sse` 的 `_STREAM_HEADERS` 仅覆盖 UA/Accept；如果未来需要代理/压缩支持，可考虑 urllib 自动处理 content-encoding 或统一封装请求头，当前非流式与流式实现分叉较大。
- 三个流式解析器都重复“json loads → 校验 dict → 错误判断”的样板，可抽出 `_iter_sse_json` 或统一事件解析器，减少协议间行为漂移。

---

## 已核对但未发现问题的点

- `_parse_tool_arguments`：`None`/`""`/`{}`/dict/正常 JSON/截断 JSON/数组/标量/bytes/bytearray 行为均符合 docstring；openai 非流式、openai 流式后处理、anthropic 流式、responses 流式与非流式（`_parse_responses_output`）调用点均已覆盖（仅 anthropic 非流式漏用，见 Low）。
- `_post_stream`：`[DONE]` 后数据确实忽略（`test_sse_assembly_content_tools_usage` + 实测）；无 `[DONE]`/finish_reason 抛 `LLMError` 正确；error chunk 抛错正确（除 `error:null` 误判）；usage 捕获与 `_chat_openai` 的 `_norm_usage_openai` 能对接。
- `_iter_sse`：HTTPError/URLError/TimeoutError 捕获顺序与消息语义正确，总 deadline 与 `min(95, timeout)` 读超时语义保留，现有 `test_sse_deadline_timeout` 通过；`[DONE]`/注释/空行/`data:` 无空格均能处理（多行 data 除外）。
- 协议头/URL：anthropic 保留 `x-api-key`、`anthropic-version`；responses 保留 `Authorization`；URL 分别沿用 `base_url + /messages`、`/responses`、`/chat/completions`；`LLM_STREAM=False` 回退非流式路径在 `_chat_openai`/`_chat_anthropic`/`_chat_responses` 均生效，`_post` 的 `stream` 参数路由测试通过。
- Anthropic 流式：标准 `message_start`/`content_block_start`/`content_block_delta(text_delta/input_json_delta)`/`message_delta(usage)`/`message_stop` 拼装、usage 合并、缺 `message_stop` 抛错、多工具块交错（脚本实测）均正常；`event:` 行跳过不影响标准单行 data。
- Responses 流式：标准 `output_item.added`/`function_call_arguments.delta`/`output_item.done` 正常顺序、多工具调用（脚本实测）、`response.failed`/error 抛错、缺 `response.completed` 抛错正常；`output_text.delta` 与 tool call 共存的标准顺序正常。
- 现有测试结果：`TestStreamPost` + `TestToolArgumentParsing` + `TestProtocolStreaming` + `TestResponsesProtocol` 共 19 passed（按协调要求只跑这组定向用例，未跑全量，未触碰端口/keys）。
