# 评审报告：B/C 批次（http-request / evidence-read / 截断 / 配置 / 回收 / 并发锁）

评审范围：新增 `camty/adapters/http_request.py`、`camty/adapters/evidence_read.py`；改动 `camty/adapters/registry.py`、`camty/agent/engine.py`、`camty/agent/runner.py`、`camty/agent/explore.py`、`tests/test_engine_fixes.py`、`tests/test_upgrades.py`。
评审方式：静态阅读 + 独立小片段验证（未运行全量 pytest、未绑定固定端口、未修改被评审文件）。全量 pytest 由另一进程执行，本报告只基于代码与局部验证脚本。

---

## 结论：patch is incorrect（存在 1 个 Critical、2 个 High）

核心机制（结构合法截断、证据目录内读全文、启动回收 running 意图、状态锁）方向正确，测试覆盖也较扎实；但 `http-request` 的协议与 scope 边界存在可被 worker 实际触发的安全/健壮性缺陷，构成需要在合并前修掉的阻塞项。另有一个明确的功能缺陷：默认 `evidence-read` 的大段读取结果会被截断逻辑二次收缩，实际可用正文小于 `evidence-read` 自身承诺的 `limit`。

---

## Findings

### C1 — Critical：`http-request` 接受非 HTTP(S) scheme，`file://127.0.0.1/...` 可通过 scope 校验并进入 urllib 打开本地文件

- 位置：`camty/adapters/http_request.py:70-97`（url 仅判空；方案校验完全缺失）；`camty/guardrail/scope.py:55-64`（`_extract_host` 只取 hostname，不校验 scheme）。
- 问题：`ctx.scope.require(url)` 对 `url` 走 `urlsplit` 取 hostname 后校验授权集合。若授权范围含 `127.0.0.1/32` 或 `localhost`（本仓测试与本地靶场常见），`file://127.0.0.1/<path>`、`file://localhost/<path>` 的 hostname 会命中授权范围并放行。随后 `http_fp.fetch` 用 curl_cffi 会失败返回 `None`，回退 `urllib.request.urlopen`。实测 `urllib.request.Request("file://127.0.0.1/etc/passwd", method="GET")` 构造成功（`type=file`, `host=127.0.0.1`），`urlopen` 在 Windows 返回 `URLError`（路径解析失败），在 Linux 上会用 `FileHandler` 读取本地文件。同样 `ftp://`、`data:`、`gopher:` 等 scheme 也会进入探测循环。
- 触发场景：worker 被诱导或自行调用 `http-request`，`url="file://127.0.0.1/... "`；scope 只看 host 放行；回退路径打开本地资源。即便当前 Windows 下 `file://` 因路径报错，也不能把安全性寄托于平台差异；`ftp://` 等 scheme 会在回退路径直接发起非 HTTP 协议请求，绕过 HTTP 语义与 header 约束。
- 验证方式（已执行）：`Scope({"domains":["localhost"],"cidrs":["127.0.0.0/8"]}).require("file://127.0.0.1/etc/passwd")` 返回放行；`urllib.request.Request("file://127.0.0.1/etc/passwd", method="GET")` 构造成功。
- 建议修复：在 `http_request.py` 的 `ctx.scope.require(url)` 之前校验 `urlparse(url).scheme in ("http", "https")`（拒绝空 scheme、拒绝 `file`/`ftp`/`data` 等），并用 `urlsplit(url).hostname` 非空做第二道校验；scope 层也可顺带在 `_extract_host` 里拒绝非 http(s) 方案（影响面更大，作为纵深防御）。
- 严重度：Critical（本地任意文件读取/非 HTTP 协议请求可通过授权范围内主机触发；属于实现未满足 Camty scope 契约）。

### H1 — High：`evidence-read` 默认 `limit=20000` 的结果必然触发 runner 收缩，实际返回正文被压到约 1065 字符，远小于其自身承诺

- 位置：`camty/agent/runner.py:26-40`（`_TRUNC_STRING_LIMIT=1000`，`_shrink_value` 对任意字符串超 1000 收缩）；`camty/adapters/evidence_read.py:30-36, 78-100`（schema 默认 20000，单条 `text` 字段直接装入 `data`）。
- 问题：`evidence-read` 的返回结构是 `{"summary": ..., "data": {"text": <最多 20000 字符>}}`。经 `tool_content_json`（默认上限 16000）时，`_shrink_value` 会先把 `data.text` 收缩到 1000 字符，然后输出总长度约 1.2KB 的 JSON。实测：`payload = {"data":{"text":"A"*20000, ...}}` 经 `tool_content_json` 后 `len(out)≈1234`，`data.text` 仅剩 1065 字符，且 `_truncated` 为 true。worker 按设计每读 20000 字符需要分 20 次调用，实际每次只能拿到约 1000 字符，读全文效率退回甚至劣于旧的 2000 截断；更糟的是 `_truncated` 标记出现，worker 无法区分是“文件读完了”还是“结果被二次截断”。
- 触发场景：worker 任何一次默认参数的 `evidence-read` 调用（`limit` 不显式给小值）。
- 验证方式（已执行）：独立脚本构造与 `evidence_read` 相同形状的 payload，调用 `tool_content_json`，打印 `len(out)` 与 `len(parsed["data"]["text"])`。
- 建议修复：给 `tool_content_json` 增加“需保留字段”或“宽字符串豁免”能力（例如对 `evidence-read` / `browser-visit` 这类大文本工具，按字段整体返回时不收缩 `data.text`，或把 `TOOL_RESULT_LIMIT` 提升到能容纳单个默认 `limit` 的大小，同时把 `evidence-read` 默认 `limit` 调到与截断上限匹配、并在 schema 里告知 worker 单次上限）。另一种更简单：`evidence-read` 默认 `limit` 降低到 ~6000 并让 runner 对 `data.text` 豁免收缩；无论如何 `evidence-read` 的 `limit` 契约必须与 `tool_content_json` 的实际可用上限一致。
- 严重度：High（新增工具的核心功能被自己引入的截断逻辑削掉，且与工具 schema 的默认值相矛盾）。

### H2 — High：`http-request` 未捕获 `urllib.request.Request` 构造异常与超时值异常，非法 URL/timeout 会以未处理异常穿透 worker 工具循环

- 位置：`camty/adapters/http_request.py:53-67`（`_urllib_request` 内 `urllib.request.Request(...)` 在 `try` 之外）；`95-121`（调用处只捕获 `URLError/TimeoutError/OSError`，`ValueError` 不捕获）；`:92`（`timeout = float(...)` 允许负数/0，未做范围校验）。
- 问题：
  - `urllib.request.Request("http://[::1", method="GET")` 抛 `ValueError: Invalid IPv6 URL`；`http://example.com:99999/` 通过 scope 校验后在 `urlopen` 阶段可能抛 `http.client.InvalidURL` 或 `ValueError`；这些异常不在 `except (urllib.error.URLError, TimeoutError, OSError)` 范围内，会穿透 `http_request.run`，到 `engine._execute_tool_call` 才被兜底 `except Exception` 转成 `{"error": ...}`，`evidence`/审计记录丢失，且 `http_fp.fetch` 若返回 `None` 之后实际请求失败时不会写入审计失败记录（回退路径的 `URLError` 分支会写，但构造异常不会）。
  - `timeout` 允许 `0`、负数：`urllib.request.urlopen(..., timeout=-1)` 抛 `ValueError: Timeout value out of range`（非 `OSError` 子类），同样穿透异常处理；`timeout=0` 在部分实现里被视作非阻塞或立即超时，行为不稳定。`float("nan")`/`float("inf")` 也能通过解析（`float` 接受这些字面量），进入 `urlopen` 时可能触发未定义行为。
- 触发场景：worker 传非法 URL（模型生成的 typo 很常见）、`timeout=-1`/`0`/`nan`。
- 验证方式（已执行）：`urllib.request.Request("http://[::1", method="GET")` → `ValueError`；`urlopen(Request(...), timeout=-1)` → `ValueError`；`float("nan")` 解析通过。
- 建议修复：在 `run()` 内校验 `0 < timeout <= 合理上限` 且 `math.isfinite`；把所有构造/请求异常（至少 `ValueError`、`http.client.HTTPException`、`Exception` 在适配器边界内）统一转成 `_error` 或失败 `ToolResult` 并写审计；把 `Request(...)` 构造移入 `try` 内部。
- 严重度：High（违反“适配器自身契约：输入错误应返回结构化错误并写审计”，在 worker 循环里表现为工具调用异常被静默吞掉，且 `timeout` 负值可稳定复现）。

### M1 — Medium：`http-request` 的 `resp_headers` 仅来自 urllib 回退路径；走 `http_fp.fetch` 成功路径时证据与返回里没有响应头（与工具描述/“完整响应落证据”不完全一致）

- 位置：`camty/adapters/http_request.py:107-110, 126-129, 147-148`；`camty/modules/http_fp.py:45-73`（`fetch` 只返回 `(text, status)`，不返回 headers）。
- 问题：成功路径 `http_fp.fetch` 返回后 `resp_headers=None`，`ev_lines` 只有方法和状态码 + body，没有响应头；`data` 也不含 `headers`。回退路径则包含 `headers`。测试 `test_fingerprint_path_preferred` 仅断言 status/body，未覆盖 headers 缺失。对安全验证来说响应头（Set-Cookie、Location、CORS、安全头）经常是判定依据；当前行为在默认（curl_cffi 可用）情况下缺失。
- 建议修复：让 `http_fp.fetch` 返回 headers（如 `(text, status, headers)`），或 `http-request` 在成功路径接受的 tuple 长度兼容两种返回；证据里统一包含响应头。
- 严重度：Medium（功能数据缺失，不造成崩溃/越权）。

### M2 — Medium：环境变量 `int(os.environ.get(...))` 遇非法值会导致模块 import 崩溃；`PER_INTENT_STEPS`/`MAX_RESPAWN` 的 `0`/负数不报错但语义异常

- 位置：`camty/agent/engine.py:39`、`:52`；`camty/agent/runner.py:24`。
- 问题：
  - 实测 `CAMTY_PER_INTENT_STEPS=abc`、`CAMTY_MAX_RESPAWN=abc`、`CAMTY_TOOL_RESULT_LIMIT=abc` 以及空串 `""` 都会在 `import camty.agent.engine` / `runner` 时直接抛 `ValueError`，进程无法启动（服务/CLI 全部挂）。这是配置拼写错误的常见场景。
  - `CAMTY_PER_INTENT_STEPS=0` 或负值不报错，导致 `for step_i in range(PER_INTENT_STEPS)` 不执行任何工具循环（0 步直接进 settlement 收尾轮），行为静默降级；`CAMTY_MAX_RESPAWN=-3` 时 `count > limit` 立即把所有 item 判死循环 blocked。`CAMTY_TOOL_RESULT_LIMIT=0` 时所有工具结果都被压成 `{"_truncated": true}`（20 字符），worker 看不到任何有效工具输出。
- 触发场景：运维/配置文件拼写错误或误设 `0`。
- 验证方式（已执行）：子进程 import 测试输出 `ValueError: invalid literal for int() with base 10: 'abc'`（三种环境变量均复现）；`'0'`/`'-3'` import 成功。
- 建议修复：封装 `_env_int(name, default, minimum)`，非法值回退默认并在 stderr/日志打警告；对 `PER_INTENT_STEPS` 设置下限（如 >=1）、`MAX_RESPAWN` 下限（如 >=0）、`TOOL_RESULT_LIMIT` 下限（如 >= 200）。默认语义不变。
- 严重度：Medium（真实缺陷，会阻断导入/静默改变运行预算；非网络/安全越权）。

### M3 — Medium：`reclaim_running` 在 `Engine.run()` 启动时无差别回收所有 `running` 意图，不区分“本进程遗留”与“另一引擎/进程正在执行”，且不重置 todolist item 状态

- 位置：`camty/agent/explore.py:64-74`；`camty/agent/engine.py:238-241`。
- 问题：
  - `reclaim_running` 把所有 `kind=intent, status=running` 节点改回 `pending`，没有任何进程归属/心跳/时间戳判断。API 层（`camty/api/app.py:205-207`）仅用进程内 `_ENGINE_STATE` 守卫同一进程的并发启动；CLI 与 API、或两个 CLI 进程可以同时对同一 engagement 运行 `Engine.run()`，后者启动时会把前者正在跑的意图强行改回 `pending`，前者 `_drain_workers` 的 `intents_pending()` 可能再次认领同一意图，导致同一 node 双 worker 并发执行、写回状态互相覆盖。
  - 测试 `test_engine_run_reclaims_and_executes` 只覆盖单进程“遗留 running”场景，没有覆盖多进程/双引擎场景，也没有覆盖节点 running 但对应 todolist item 已 done/blocked 的不一致场景；回收时未同步 todolist item 的 `intent_id`/状态。
  - 异常路径：如果 `reclaim_running()` 内部 `db.update_exploration_status` 抛异常，`Engine.run()` 直接退出（无 try/except），与“启动回收为 best-effort”预期不符。
- 建议修复：给 intent 节点加 run_id/心跳或至少 `updated_ts` 超时窗口后回收；或在启动回收前检查同 engagement 是否有活跃引擎锁（文件锁/DB 会话标记）；同步 todolist 中引用该 node 的 item 状态；对回收异常做 try/except 记录后继续。
- 严重度：Medium（并发/多进程场景有真实一致性风险，但单进程标准路径正确）。

### M4 — Medium：`_state_lock` 只保护了 `_steps`/计数 dict 的原子操作，但多个复合“读-判断-写”仍存在 TOCTOU 窗口，测试未覆盖并发语义

- 位置：`camty/agent/engine.py:221-235`、`:328-341`（`count` 读取与 `_spawn_counts[item_id] = count + 1` 分属两个锁区，中间有 `add_node`/`mark`/`link` 等外部调用）、`:537-550`、`:417-424`。
- 问题：
  - `_plan_round` 在锁内读出 `count`，锁外执行 `graph.add_node`/`todolist.mark`/`graph.link`，最后再次进锁写 `count+1`。同一 item 并发的两次派发可以读到相同 `count`，最终只记一次自增，突破 `MAX_RESPAWN` 上限。当前 `_plan_round` 只在主线程调用，实际上不会并发，但锁设计给人的保证强于实际，后续若并行规划就会失效。
  - `_claim_model_error_retry` 语义与原逻辑有一处不等价：原条件是 `self._steps < self.max_total_steps`，新实现用 `if self._steps >= self.max_total_steps: return None`。当 `max_total_steps == UNLIMITED_BUDGET (10**9)` 时等价；当用户在 `max_total_steps` 恰被其他线程推进到等于上限后调用时两者都拒绝，这点等价。但原逻辑读取 `_steps` 无锁，新逻辑锁内读取更严格；差异可以接受，然而 `_claim_model_error_retry` 成功时不自增 `_steps`（与原逻辑一致），若它只作为“额度”而实际重跑又消耗步数，行为保持原样。
  - `_bump_steps` 覆盖所有 `self._steps` 写入点（已搜索全文件：`_steps` 仅剩 `_bump_steps` 内的 `+= 1`、`__init__` 初始化、只读判断与汇总打印），覆盖完整。
  - 测试 `test_model_error_retry_claim_bounded_concurrently` 只测 `_claim_model_error_retry` 直接并发，未测 `_worker` 在真实异常路径上的并发/步数预算交互；`test_concurrent_bump_steps` 是纯函数级测试。属于覆盖不足而非错误。
- 建议修复：复合操作（读 count → 判断 → 记 intent → 写 count）收进同一锁区，或把 `_spawn_counts` 改为在 `_plan_round` 内单线程处理并加注释说明；补一条 `_worker` 并发 infra 异常下的集成测试（可用多 item 并发 + 共享预算）。
- 严重度：Medium（当前调用图下未触发实际错误，但锁语义不完整且有真实并发扩展点）。

### M5 — Medium：`http-request` 的 header 校验只拦 CRLF，未拦 NUL/控制字符/超大 header；`body` 对任意类型无界 `str().encode()`；`max_body` 负数被静默夹到 0

- 位置：`camty/adapters/http_request.py:81-95`。
- 问题：
  - `HEADER_NAME_RE` 合法，但 header 值只检查 `\r`/`\n`；`a\x00b`、`a\tb` 等控制字符可进入 `urllib.request.Request`（实测构造成功）。curl_cffi 路径可能拒绝并回退，回退路径可能由 HTTP 客户端拼进请求行，造成服务端解析差异或异常；NUL 字节在部分库会截断 header 值。建议对值做可打印 ASCII/0x20-0x7E 或显式拒绝控制字符（0x00-0x1F, 0x7F）。
  - `body = str(body).encode("utf-8")`：`body` 若为 dict/list 会变成 Python repr 字符串（`" {'a': 1}"`），worker 很容易传 JSON 对象期望序列化，实际发出的是非 JSON 文本；若为超大对象（极大字符串/嵌套结构）无大小上限，可能把巨量数据写入请求 body（内存/网络放大）。建议对非 str body 做 JSON 序列化（`json.dumps`）并提示类型，或明确拒绝非字符串；增加最大 body 大小限制。
  - `max_body = max(0, int(...))`：负数/0 被夹成 0 返回空 body 且 `body_truncated=True`，行为可被误用为“只看状态码”，本身合理但 schema 未标注 minimum 且测试未覆盖负数；`max_body` 若为 `True`/`1.9` 也能被 int 接受（同类参数宽松）。`max_body` 极大值（如 10**9）时 `full_body[:max_body]` 虽不复制，但返回 data 中携带巨大字符串直接进入 runner JSON，触发二次截断/序列化成本。建议 cap `max_body` 到有限上限（如 200000）并在 schema 标 `minimum/maximum`。
- 严重度：Medium（输入校验不完整，存在行为偏差与轻微资源放大）。

### M6 — Medium：`tool_content_json` 的非 dict / 极端 limit / 深嵌套路径与信封边界存在若干缺口（多数已由测试覆盖，仍有以下未覆盖项）

- 位置：`camty/agent/runner.py:46-130`。
- 问题：
  - `_shrunk = _shrink_payload(payload, ...)` 中 `if shrunk != payload` 用深比较：当 payload 巨大/嵌套深时，构造 `shrunk` 与比较会多一次全量遍历，且对大量相等的大字符串做逐字符比较（虽然 Python 有长度/指针短路）；性能影响有限但递归无深度限制，`_shrink_value` 对极深嵌套 dict/list 会触发 `RecursionError`（例如 1000+ 层），会导致 `tool_content_json` 抛异常并穿透到调用方。`json.dumps` 本身在更深层也会失败，但 `json.dumps` 抛 `RecursionError` 会直接让 `_execute_tool_call` 的 `except Exception` 转成 error，不是结构化截断。
  - `_shrink_value` 把 `tuple` 转成 `list`；若原 payload 是 tuple，序列化结果类型变化（测试未覆盖）。非 dict payload（list/str）走 `_envelope_json({"summary": str(payload)[:200]}, ...)`，会用 `str(payload)` 对超大 list 做完整字符串化再截 [:200]，内存/时间与原始 payload 成比例（例如 100 万项 list 会先完整 `str`），构成潜在 DoS。
  - `_envelope_json` 的 `original_chars` 用 `len(json.dumps(payload...))`，在 `max_len` 极小（如 30）时 `minimal` 若超出仍返回 `tiny`；保证可解析，但 `tiny` 只有 `_truncated`，丢失 `original_chars` 与 evidence/summary，测试只断言 `_truncated` 存在；另外当 `evidence` 不是 str（如 dict）且序列化超过 500，代码 `evidence_text[:500]` 后 `evidence` 被替换为 str，类型变化。
  - `_envelope_json` 二分 `preview_len` 时每次 `dump()` 都重新 `json.dumps(envelope)`，对大 payload 的 `original_text` 复制 `preview` 切片并 json 转义；二分约 log2(len(original_text)) 次，若 `original_text` 为几 MB 且多次工具调用，CPU/内存开销明显，但可接受；建议仅在进入信封时截取 `original_text` 的 bounded 前缀（如 `max_len` 上限内）参与二分，避免每次转义整段巨型字符串。
  - 返回值可 json.loads 的性质已在各种 limit 下验证成立（0/-1/30/400/4000）；`limit=None` 用默认值正常。
- 建议修复：对递归做深度上限（超过即视为不可收缩、直接进信封）；`_shrink_value` 前判断 `isinstance(payload, (dict, list, str))`，避免对 tuple 改变类型；信封构造先把 `original_text` 限制在 `max_len` 量级前缀再二分（并单独记录完整 `original_chars`）；`_envelope_json` 对非 str evidence 保持原类型或统一转为 str 并在 hint 中说明。
- 严重度：Medium（边界输入导致异常/类型变化/性能放大，非日常路径）。

### L1 — Low：`evidence-read` 的 offset/limit 类型与边界处理宽松；目录/巨大文件/二进制读取整文件再切片

- 位置：`camty/adapters/evidence_read.py:50-80`。
- 问题：
  - `offset = max(0, int(args.get("offset", 0) or 0))`：`offset="abc"` 抛 `ValueError` 会被外层捕获返回错误（OK）；但 `offset=True` 被当 1、`offset=1.9` 被截断为 1、`limit=True` 为 1、`limit=1.9` 为 1，类型检查宽松。
  - `limit=0` 返回空文本且 `truncated=True`（`(offset+0)<total`），语义可理解但 schema 未说明 `minimum`；`offset` 超过文件长度返回空文本并 `truncated=False`。`offset` 极大（如 10**18）切片返回空，无害。
  - `resolved.read_text(...)` 对巨大文件整文件读入再按字符切片：若证据目录里存在 GB 级文件（例如大响应落盘），单次 `evidence-read` 会整文件解码到内存，再由 `tool_content_json` 截断；与 `max_limit=200000` 的设计目标不符（应按字节/流式 seek 读取）。`read_text` 本身只捕获 `OSError`，`MemoryError`/`UnicodeError`（errors=replace 已抑制解码错）可能穿透。
  - 目录已由 `is_file` 拦截，二进制用 errors=replace 转成替换字符，行为不崩溃但返回内容语义不明确；测试未覆盖目录/二进制/超大文件/offset 超界/负数 offset。
  - Windows 大小写/ADS：`sample.txt:ads` 被 `is_file` 判不存在，未构成越界；`resolve + relative_to` 对符号链接逃逸有效（`resolve` 解析后检查）；Windows 上 `C:` 相对路径 `Path("C:outside.txt")` 解析为当前盘相对路径，`is_absolute()` 为 False，会 join 到 base 下（`evidence/C:outside.txt`），不会逃逸（实测返回不存在），跨盘逃逸被 `relative_to` 拒绝（实测 `C:\...\outside.txt` 返回越界）。符号链接测试因 Windows 权限未能创建，但代码路径 `resolved.relative_to(base)` 在 resolve 后可以封死；建议补一条 Linux 上符号链接测试（或 Windows 用 junction 测试）。
- 建议修复：schema 加 `minimum`/`maximum`（offset >=0，limit 0..MAX_LIMIT），严格类型（拒绝 bool/float 或显式 int 转换）；读取按 `max_limit` 做有界读取（例如以二进制读 `offset` 对应字节范围，再解码），或至少先 `stat().st_size` 拒绝超过阈值的大文件并用流式分片；补目录/二进制/offset 越界/符号链接测试。
- 严重度：Low（正常路径正确；极端输入和大文件是健壮性问题）。

### L2 — Low：`http-request` 的 `max_body` 截断按字符、`body_truncated` 与 `summary` 的信息有轻微误导；证据文件大小不受控；同秒证据文件覆盖

- 位置：`camty/adapters/http_request.py:123-153`；`camty/adapters/base.py:31-39`。
- 问题：
  - `summary` 用 `len(body_out)` 是截断后长度，不显示全文长度/截断状态；`data` 有 `body_truncated`，但 worker 依赖 summary 时可能误判。建议 summary 标 `（已截断，全文 N 字符见证据）`。
  - 完整响应 `full_body` 无上限写入证据文件；一次请求 GB 级响应会写满磁盘/内存（`resp.read()` 无上限）。应给 `full_body` 设总大小上限（例如 5MB），超过时落盘也只保留头部并在证据注明总长度。
  - `save_evidence` 文件名精确到秒 `timestamp-adapter.txt`，同一秒内多次 `http-request`/`evidence-search` 会同名覆盖（`write_text` 直接覆盖）。本轮 `http-request` 在 worker 循环中可能同秒多次调用，覆盖导致前一次证据丢失、`evidence` 路径指向最后一次内容。既有 `save_evidence` 的全局问题，但新工具显著放大了触发频率，建议本轮顺手修（加微秒/序号/uuid 后缀，或存在则递增后缀）。
- 严重度：Low（已有基础函数问题被放大，非阻塞）。

### L3 — Low：`retester._content` 仍使用旧的字符串切片截断，未委托 `tool_content_json`，截断仍会产生非法 JSON；且它 import 的 `TOOL_RESULT_LIMIT` 已因 C 批次从 2000 变 16000，行为变化未被测试覆盖

- 位置：`camty/agent/retester.py:15, 241-246`。
- 问题：`RetestSession._content` 仍 `json.dumps(...)[:TOOL_RESULT_LIMIT] + "...(截断)"`，若复测工具结果超限，仍返回不可解析 JSON（与 C 批次的核心修复目标不一致）；并且 `TOOL_RESULT_LIMIT` 默认值从 2000 提升到 16000，retester 的输出上限被动放大，可能改变复测 LLM 的上下文行为（无测试覆盖）。检索 `tests/test_retester.py` 未看到新的截断回归。建议让 retester 也委托 `tool_content_json`，并补一条超长结果的可解析断言。严重度 Low（未被本轮改动直接引入，但被常量改动影响且遗漏统一）。

### L4 — Low：测试质量与遗漏

- 位置：`tests/test_upgrades.py:448-651`、`tests/test_engine_fixes.py:1505-1661`。
- 观察：
  - 覆盖较好的点：http-request 的 404/自定义 header/body/max_body 截断且证据保留全文/非法 method/fingerprint 路径/scope 拒绝；evidence-read 的穿越/绝对路径外/limit clamp/缺失文件/offset 切片；截断的短/长/信封/极小 limit；reclaim 的单进程回收 + 实际执行；状态锁并发自增与重试额度。
  - 缺失/薄弱：
    - `http-request` 未测 `headers` 非 dict、header 值含 `\r\n` 被拒、非法 header 名、空 url、非 http scheme（`file://`）、`timeout` 非法/负数、`urllib` 构造异常（`http://[::1`）、POST body 非 str（dict）行为、`max_body=0/负数`。
    - `evidence-read` 未测相对路径含 `..` 但最终仍在目录内（如 `sub/../sample.txt`）、绝对路径在目录内的大小写/Windows 盘符相对路径、符号链接逃逸（Linux）、目录路径、二进制/超大文件、offset 超界与负数、limit=0、非 int 类型。
    - `reclaim_running` 只测单进程场景；未测多引擎并发启动、节点 running 但 item 已终态、回收后 todolist intent_id 一致性。
    - `_state_lock` 只测 helper 本身，未测 `_plan_round`/`_llm_plan`/`_rearm_blocked` 在并发或交错下的真实一致性；`_claim_model_error_retry` 未测 `max_total_steps` 边界（达到上限时返回 None）。
    - 测试存在 `if "CAMTY_..." not in os.environ` 的条件断言：当 CI 或本地设置了该环境变量时，这些默认语义断言会被跳过（真实回归可能漏检）；`test_default_limit_is_configurable_constant` 同样。建议用 `mock.patch.dict(os.environ, {}, clear=...)` 或直接测试默认值常量（或至少在条件跳过时 `skipTest` 说明）。
    - `TestEngineStateLock.test_model_error_retry_claim_bounded_concurrently` 依赖 `MODEL_ERROR_RETRIES=2`，测试通过 8 线程同时调用断言恰好返回 1..2，但未验证 `_worker` 实际异常路径中 `time.sleep(MODEL_ERROR_BACKOFF)` 与重试次数/步数预算交互；且这类线程测试可能偶发通过但未验证失败分支（例如 `max_total_steps=0` 时 `_claim_model_error_retry` 应立即返回 None）。
  - 无虚假断言（断言均对真实返回值/DB 状态），但 `test_engine_run_reclaims_and_executes` 的 `_plan("done")` 备用项实际上可能未被消费，脚本未检验 router 消耗完整性，如果执行顺序变化测试可能因脚本多余而静默通过。
- 建议：补齐上述边界用例；把环境变量条件断言改为显式隔离；增加 Linux 符号链接与多引擎回收回归（用临时目录+可控 mock，不绑固定端口）。

### L5 — Low：`tests/` 卫生与 README 套件数守卫

- 位置：`tests/`、`README.md:176`、`README.en.md`、`tests/test_hygiene.py:46-80`。
- 结果：已静态检查 `tests/**/*.py` 无 `[A-Z]:\` 盘符字面量（正则扫描 0 命中）；`tests/test_*.py` 数量 31，`README.md` 的 `31 个套件` 与 `README.en.md` 的 `31 suites` 一致；本轮未新增测试文件（只扩展既有 `test_engine_fixes.py` / `test_upgrades.py`），不会触发 `TestReadmeCountConsistency.test_suite_count_matches_files` 失败。无需修改。但若后续新增测试文件，记得同步 README 两处。
- 严重度：信息性，无问题。

### L6 — Low：文档/提示词仍声称 `"http-request"` 这类名字不存在

- 位置：`camty/agent/engine.py:98`（`PLANNER_SYSTEM` 例子：“tool 只能写适配器清单里真实存在的名字（如 browser-visit / browser-action / httpx——禁止虚构，"http-request" 这类名字不存在）”）。
- 问题：本轮已把 `http-request` 注册进 REGISTRY 并出现在规划者工具箱清单里；提示词仍把 `http-request` 当“不存在”的反例，会误导规划者不用这个新工具（与 BUG-19 工具箱清单的目标相悖）。建议更新示例为仍不存在的名字（如 `http-fetch` 或 `curl-request`），并考虑在规则/提示中说明 `http-request` 的 scope 与证据约束。
- 严重度：Low（提示词陈旧导致新工具采用率下降）。

---

## 逐项核对结论（A-H）

- A. `http-request`：scope 校验位置在参数解析之后、发请求之前（`http_request.py:97`），但只校验 host，不校验 scheme（C1）；method 正则 `^[A-Za-z]+$` 充分拒绝 CRLF/空格/控制字符（测试 `test_invalid_method_rejected` 覆盖 `GET\r\nX: 1`）；header 名正则符合 RFC 7230 token，值只拦 `\r\n`，NUL/控制字符未拦（M5）；`http_fp.fetch` 返回 `None` 时回退，捕获 `Exception` 范围过宽（会把指纹层实现错误也静默回退，但保证了不阻塞）；回退路径 `HTTPError` 处理正确（返回 4xx/5xx body 与状态码），但 `Request()` 构造/`timeout` 异常未捕获（H2）；body 编码为 UTF-8（非 str 会 `str()` 成 repr，M5）；`max_body` 截断按字符且保留完整 body 落证据（测试覆盖），但无总大小上限（L2）；证据落盘含请求行/状态码/响应头（仅回退路径有头，M1）/空行/完整 body；审计记录成功与部分失败路径，但构造异常路径无审计（H2）；scope/SSRF 本身属工具设计范围，实现未违反“先 scope 后请求”，但 scheme 缺失等于绕过了 scope 的 HTTP 语义前提（C1）。
- B. `evidence-read`：路径穿越/符号链接/跨盘逃逸经 `resolve + relative_to` 封死（实测 `../`、`..\`、绝对路径外、`C:relative`、`C:\outside` 均拒绝；符号链接因 Windows 无权限未能实测但代码逻辑正确，需补 Linux 测试）；绝对路径仅允许 resolve 后在 `evidence_dir` 内（实测目录内绝对路径通过）；offset/limit 负数夹到 0、超大 limit 上限 200000（测试覆盖）、limit=0 返回空且 truncated=True；目录由 `is_file` 拦截、二进制 errors=replace 不崩溃但语义弱、巨大文件整文件读入内存（L1）；证据文件名同秒覆盖风险存在于 `save_evidence` 全局函数，新 `http-request` 放大触发频率（L2）。
- C. 截断 helper：所有 limit 下返回值均可 `json.loads`（实测 0/-1/30/400/4000）；`evidence` 路径在收缩路径与信封路径保留（测试覆盖；但 `evidence` 非 str 且 >500 时类型变为 str，M6）；`_truncated` 与 `original_chars` 在收缩/信封中出现，但极小 limit 的 `tiny` 丢 `original_chars`/summary/evidence（M6）；非 dict payload 先 `str(payload)` 再截，超大 list 性能风险（M6）；深嵌套递归无深度限制（M6）；`_shrink_value` 把 tuple 变 list（M6）；`runner._tool_content` 与 `engine._tool_content_json` 都已委托 `tool_content_json`（确认）；`retester.py` import `TOOL_RESULT_LIMIT` 未被破坏但 `_content` 未委托且默认上限从 2000 变 16000（L3）。
- D. 环境变量：`abc`/空串 → import 时 `ValueError` 已复现（M2，真实缺陷）；`0`/`-3` 不崩溃但语义异常（PER_INTENT_STEPS=0 无工具循环，MAX_RESPAWN=-3 立即 blocked，TOOL_RESULT_LIMIT=0 所有结果被压成 tiny，M2）；默认值保持 12/2/16000（测试 `test_defaults_preserved` 有环境变量条件跳过的问题，L4）。
- E. `reclaim_running`：会无差别回收所有 running intent，不区分进程/心跳，API 层有进程内单引擎守卫但跨进程/CLI+API 可并发误伤（M3）；节点状态回 pending 但 todolist item 的 intent_id/status 未同步（M3）；`_flush` 正确使 `_nodes` 重载；Engine.run 在 `_ensure_goal` 之前调用回收（位置正确）；`reclaim_running` 异常未捕获（M3）；测试只覆盖单进程僵尸场景与执行路径，未覆盖多引擎/终态不一致（L4）。
- F. 并发锁：`_state_lock` 覆盖了 `_bump_steps`、`_model_error_retries` 读取-判断-自增、spawn/rearm 计数的读取/写入，但 `_plan_round`/`_rearm_blocked`/`_llm_plan` 复合操作跨锁区存在 TOCTOU（M4）；锁内无外部调用（`_state_lock` 只包 dict/整数操作，不调用 graph/db），无死锁风险；`_claim_model_error_retry` 与原逻辑语义等价（达到上限返回 None，计数+1），但原逻辑用 `self._steps < self.max_total_steps` 的 check 与新锁内 check 等价；`_bump_steps` 调用点覆盖全部 `self._steps` 修改（搜索确认仅 `_bump_steps` 内自增），`_steps` 其余仅读取/初始化/summary 打印。
- G. 测试质量：happy path 为主但覆盖了主要错误路径（非法 method、scope 拒绝、穿越、缺失文件、limit clamp、404、fp 路径、边界截断）；有少量薄弱/条件跳过断言与环境变量隔离问题（L4），无虚假断言；缺少 scheme/构造异常/并发回收/真实多线程 worker 回归。
- H. 测试卫生：无 `[A-Z]:\` 字面量（静态扫描 0 命中）；未新增测试文件，31 套件与 README 两处一致，`test_hygiene` 守卫不会红。

---

## 汇总

- 真实 bug：C1（Critical，file:// 等非 HTTP scheme 绕过 scope/打开本地文件）、H1（High，evidence-read 默认结果被二次收缩到 ~1065 字符）、H2（High，http-request 未捕获构造/超时异常）、M1（Medium，指纹路径缺响应头）、M2（Medium，非法环境变量 import 崩溃与 0/负值语义异常）、M3（Medium，reclaim 跨进程误伤/状态不一致）、M4（Medium，复合状态操作 TOCTOU 与测试覆盖不足）、M5（Medium，header 控制字符/body 类型与大小/max_body 校验不完整）、M6（Medium，截断 helper 边界/性能/类型）、L1（Low，evidence-read 类型宽松/大文件整读/测试缺失）、L2（Low，summary 误导/证据大小/同秒覆盖）、L3（Low，retester 未委托截断）、L6（Low，提示词仍称 http-request 不存在）。
- 建议（非 bug）：L4 测试补齐与环境变量断言隔离、L1/L2 的健壮性增强、L6 文档更新。
