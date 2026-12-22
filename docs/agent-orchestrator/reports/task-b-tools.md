# Task B 报告：通用工具适配器

## 交付

- 新增 `camty/adapters/http_request.py` → `HttpRequestAdapter`（name `http-request`）
  - 任意 method/url/headers/body/timeout/max_body；校验 url 非空、method 仅字母 token、请求头名 token 化且拒绝 CRLF。
  - `ctx.scope.require(url)` 范围校验，`ScopeError` 原样抛出。
  - 优先 `http_fp.fetch`（Chrome 指纹），返回 None 回退 urllib；HTTPError 4xx/5xx 视为正常响应。
  - 响应 utf-8 errors="replace" 解码；按 `max_body` 截断并标 `body_truncated`；完整响应（状态/头/正文）经 `ctx.save_evidence` 落盘。
  - `ctx.audit.record("http-request", ..., ok=..., note=...)` 留痕；返回 url/method/status/body/body_truncated/可选 headers 与 evidence 路径。
- 新增 `camty/adapters/evidence_read.py` → `EvidenceReadAdapter`（name `evidence-read`）
  - 读取 `ctx.evidence_dir` 内普通文本文件；相对路径基于证据目录，resolve 后 `relative_to` 强制留在目录内，拒绝 `..`/跨盘/符号链接逃逸（返回错误结果而非抛异常）。
  - 支持 offset/limit 切片（limit 上限 200000），返回 path/offset/limit/total_chars/truncated/text 并审计留痕。
- `camty/adapters/registry.py`：注册两个适配器（导入与 `_ADAPTERS`），未改其它行为。
- `tests/test_upgrades.py`：新增 `TestHttpRequestAdapter`（本地 http.server：GET/POST、自定义头、body 回显、404 正文、scope 拒绝、max_body 截断与完整证据、非法方法、指纹路径优先）与 `TestEvidenceReadAdapter`（全文/切片/末尾/目录内绝对路径/`../` 与目录外绝对路径拒绝/limit 钳制/缺失文件）。测试中 mock `http_fp.fetch` 返回 None 以确定性走 urllib 回退；无盘符字面量。

## 测试结果

```
python -m pytest tests/test_upgrades.py tests/test_modules.py tests/test_scope_hardening.py tests/test_hygiene.py -q
95 passed in 3.06s
```

## 遗留风险

- `http_fp.fetch` 只返回 (text, status)，指纹路径拿不到响应头，`data["headers"]` 仅在 urllib 回退路径提供。
- `save_evidence` 文件名按秒级时间戳生成，同一秒内多次调用同名适配器会覆盖证据文件（既有框架行为）。
- 证据目录内符号链接若最终指向目录外会被 resolve 后的 `relative_to` 拦截；指向目录内的符号链接按普通文件允许。
