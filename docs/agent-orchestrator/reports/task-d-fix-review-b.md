# 任务 D：修复 review-b-engine 阻塞与重要项

评审报告：`docs/agent-orchestrator/reviews/review-b-engine.md`
范围：仅修改源码与测试，未触碰 `engagements/`、未读写 `keys*.json`、未重启/终止进程、未 git commit。

## 改动文件

- `camty/adapters/http_request.py`
- `camty/adapters/evidence_read.py`
- `camty/agent/runner.py`
- `camty/agent/engine.py`
- `camty/agent/explore.py`
- `camty/agent/retester.py`
- `tests/test_upgrades.py`
- `tests/test_engine_fixes.py`
- `tests/test_retester.py`

## 逐项修复

### C1 Critical — http-request scheme 校验

- 在 `ctx.scope.require(url)` 之前用 `urllib.parse.urlsplit` 解析 URL：仅允许 `http`/`https`，拒绝 `file`/`ftp`/`data`/`gopher` 及空 scheme；`hostname` 为空也拒绝；`urlsplit` 抛 `ValueError`（如 `http://[::1`）同样转为结构化错误。
- 所有拒绝路径走 `_error()`，写入 `audit.jsonl` 失败记录（`ok=False`），且不会进入 `http_fp.fetch` / urllib。
- 测试：`test_non_http_schemes_rejected_with_audit`（覆盖 `file://`、`ftp://`、空 scheme `127.0.0.1/x`、`//127.0.0.1/x`、`data:`、`gopher:`，并断言审计失败记录数量）、`test_missing_hostname_rejected`、`test_url_parse_error_returns_structured_error`。

### H1 High — evidence-read 结果被二次收缩

- `evidence_read.py` 新增 `DEFAULT_LIMIT = 8000`，schema 默认值与 `run()` 默认取值同步为 8000（`maximum` 仍为 200000）。
- `runner.py` 的 `_TRUNC_STRING_LIMIT` 从 1000 提升到 8000，使 `browser-visit`（`MAX_TEXT=6000`）与 `evidence-read` 默认 8000 正文均能原样通过 `tool_content_json`；总上限 `TOOL_RESULT_LIMIT=16000` 继续约束整体，超限时仍收缩/信封化为合法 JSON。
- 测试：
  - `tests/test_engine_fixes.py::TestToolResultTruncation::test_8000_char_text_not_second_truncated`（`data.text` 长度 == 8000，无 `_truncated`）
  - `tests/test_engine_fixes.py::TestToolResultTruncation::test_over_16000_payload_still_valid_json`（超过 16000 时输出 ≤16000 且 `json.loads` 合法、带 `_truncated`）
  - `tests/test_upgrades.py::TestEvidenceReadAdapter::test_default_limit_8000_not_second_truncated`（真实适配器默认读取 9000 字符文件 → 8000 字符，经 `tool_content_json` 后仍 8000 且无 `_truncated`）
  - `test_registered_and_flags` 增加 schema 默认 `limit == 8000` 断言。

### H2 High — http-request 异常与参数边界

- `_urllib_request` 将 `urllib.request.Request(...)` 构造移入 `try`。
- 回退路径统一捕获 `urllib.error.URLError`、`TimeoutError`、`OSError`、`ValueError`、`http.client.HTTPException`，返回结构化错误并写审计失败记录。
- 校验 `timeout`：必须为有限数且 `0 < timeout <= 300`，拒绝 `nan`/`inf`/负数/0/超过上限/非数字。
- 测试：`test_invalid_timeout_rejected`（0、-1、nan、inf、301、abc）、`test_urllib_value_error_returns_structured_error`（mock `_urllib_request` 抛 `ValueError`，断言错误与审计失败）。

### M2 — 环境变量解析

- `runner.py` 新增 `_env_int(name, default, minimum)`：空串/非法值回退默认并向 stderr 打印警告；低于下限夹到 `minimum`。
- `engine.py` 复用该函数。
- `TOOL_RESULT_LIMIT = _env_int("CAMTY_TOOL_RESULT_LIMIT", 16000, 200)`，`PER_INTENT_STEPS = _env_int("CAMTY_PER_INTENT_STEPS", 12, 1)`，`MAX_RESPAWN = _env_int("CAMTY_MAX_RESPAWN", 2, 0)`；默认值保持 16000/12/2。
- 测试（子进程隔离，不污染全局环境）：
  - `tests/test_engine_fixes.py::TestConfigurableBudgetConstants::test_invalid_env_values_fall_back_without_crash`（abc/空串/xyz → 16000 12 2，stderr 含回退警告）
  - `tests/test_engine_fixes.py::TestConfigurableBudgetConstants::test_below_minimum_env_values_clamped`（0/-5/-3 → 200 1 0）

### M5 — http-request 输入健壮性

- header 值拒绝控制字符（`0x00-0x1F` 与 `0x7F`，含 tab 与 CR/LF）。
- `body` 为 dict/list 时用 `json.dumps(..., ensure_ascii=False)` 序列化，若未显式提供 `Content-Type` 则自动补 `application/json`（大小写不敏感检查）；序列化失败返回结构化错误。
- 请求体字节数上限 2MB，超出返回结构化错误。
- urllib 响应读取上限 5MB（`resp.read(MAX_RESPONSE_BYTES + 1)`），超出截断并在证据与 `data.response_truncated` 注明。
- `max_body` 上限 200000（夹到 `[0, 200000]`），schema 增加 `minimum: 0` / `maximum: 200000`；`timeout` schema 增加 `minimum/maximum`。
- 测试：`test_header_control_chars_rejected`、`test_dict_body_json_serialized_with_content_type`、`test_explicit_content_type_not_overridden`、`test_oversized_body_rejected`、`test_max_body_schema_bounds_and_clamp`（本地 http.server 增加 `/api/json` 回显 Content-Type 与 body）。

### M3 — reclaim_running 健壮性

- `Engine.run()` 对 `graph.reclaim_running()` 加 `try/except`：失败打印 `[engine] 回收遗留 running 意图失败（继续启动）` 后继续启动流程。
- `explore.reclaim_running` 保持状态更新后 `_flush()` 刷新缓存，并补充注释；测试断言同实例 `intents_pending()` 立即看到回退后的节点。
- 测试：`test_engine_run_continues_when_reclaim_fails`（mock `reclaim_running` 抛 `RuntimeError`，引擎仍完成意图）；`test_reclaim_running_returns_pending` 增加同实例缓存刷新断言。
- 遗留：未实现跨进程锁/心跳/run_id 归属，跨进程双引擎同时运行仍可能互相回收 running 意图；需后续设计 engagement 级文件锁或 DB 会话标记（评审报告 M3 的完整方案）。

### L3 — retester `_content` 委托统一截断

- `RetestSession._content` 改为调用 `camty.agent.runner.tool_content_json(payload)`，保持静态方法签名与所有调用点兼容；超长结果输出合法 JSON 截断结构。
- 测试：`tests/test_retester.py::TestRetester::test_content_truncation_stays_valid_json`（超长 payload 可 `json.loads` 且含 `_truncated`）。

### L6 — PLANNER_SYSTEM 反例更新

- `engine.py` 的 `PLANNER_SYSTEM` 中把 `"http-request" 这类名字不存在` 改为 `"http-fetch" 这类名字不存在`。
- 测试：`tests/test_engine_fixes.py::TestConfigurableBudgetConstants::test_planner_prompt_uses_really_missing_tool_example`。

## 测试命令与结果

```bash
python -m pytest tests/test_upgrades.py tests/test_engine_fixes.py tests/test_retester.py tests/test_modules.py tests/test_hygiene.py -q
```

结果：`180 passed in 10.60s`。

## 新增/改动测试清单

- `tests/test_upgrades.py`
  - 新增：`test_non_http_schemes_rejected_with_audit`、`test_missing_hostname_rejected`、`test_invalid_timeout_rejected`、`test_url_parse_error_returns_structured_error`、`test_urllib_value_error_returns_structured_error`、`test_header_control_chars_rejected`、`test_dict_body_json_serialized_with_content_type`、`test_explicit_content_type_not_overridden`、`test_oversized_body_rejected`、`test_max_body_schema_bounds_and_clamp`、`test_default_limit_8000_not_second_truncated`
  - 改动：`test_registered_and_flags`（evidence-read limit 默认 8000 断言）；本地测试 handler 增加 `/api/json` 分支。
- `tests/test_engine_fixes.py`
  - 新增：`test_8000_char_text_not_second_truncated`、`test_over_16000_payload_still_valid_json`、`test_engine_run_continues_when_reclaim_fails`、`test_invalid_env_values_fall_back_without_crash`、`test_below_minimum_env_values_clamped`、`test_planner_prompt_uses_really_missing_tool_example`
  - 改动：`test_reclaim_running_returns_pending`（增加同实例缓存刷新断言）。
- `tests/test_retester.py`
  - 新增：`test_content_truncation_stays_valid_json`。

## 遗留项（本轮未处理）

- M1：`http_fp.fetch` 成功路径仍不返回响应头，证据/返回中 `headers` 缺失（需改 `camty/modules/http_fp.py`，不在本轮允许修改文件列表）。
- M4：`_state_lock` 复合操作 TOCTOU 与并发集成测试未扩展。
- M6：`tool_content_json` 深嵌套/tuple/非 dict 巨型 payload 等边界未改动。
- L1/L2：`evidence-read` 大文件整读、证据文件同秒覆盖、完整响应证据落盘上限未改动（本轮仅对 urllib 读取加了 5MB 上限）。
- L4：其余测试覆盖与环境变量条件断言隔离未全面清理（本轮新增环境变量测试已用子进程隔离）。
- M3 的多进程互斥/心跳归属未实现。
