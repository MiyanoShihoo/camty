# Camty v0.2.0

本次更新聚焦于**多智能体引擎默认启用**、**新增三个适配器**（`java-deser`、`race-fire`、`collaborator`）、**盲注提取能力补齐**以及**系列赛事监督脚本**。全量回归 605 项通过（1 项跳过），共 37 个测试套件。

## 新增功能

- **多智能体团队默认启用**：`camty engine` 默认运行 planner + workers 编排，`--no-agent` 可退回确定性 pack plan；API `EngineRequest.agent` 默认 `True`。
- **`java-deser` 适配器**：Java 反序列化载荷生成与 Cookie 触发，支持 `translet`（CC6 + TemplatesImpl 信标外带读文件）与 `command`（ysoserial 命令执行）两种模式，附 `translet_gen.bsh`。
- **`race-fire` 适配器**：并发竞速请求，支持 last-byte 尾字节对齐与 HTTP/2 单包发送，最多 64 请求，带 scope 校验与限速。
- **`collaborator` 适配器**：通过本地 Burp Suite 2024.9 桥接（`scripts/burp_collab_bridge`，`127.0.0.1:8777`）生成 Collaborator 载荷并轮询 DNS/HTTP/SMTP 交互，支持 `http.request_body`。
- **系列监督脚本**：`scripts/sqli_series_supervisor.py`、`xss_series_supervisor.py`、`csrf_series_supervisor.py`、`clickjacking_series_supervisor.py`，支持 2 小时窗口、单题预算、实例启动重试 3 次、已解出提前结束、Solution 写入 `evidence/solution.txt`，并附带对应题表（`engagements/*_labs.json`）。

## 改进

- **`sqli-blind-extract`**：去掉 finding 门控（自带 1=1/1=2 校准，fail-closed）；新增 `status` oracle（真值 5xx / 假值 200）、缺失型 boolean marker（`false_marker` 可留空）、`substr_fn`（Oracle 传 `SUBSTR`）。
- **`browser-action`**：新增 `hover`、`rect`（元素相对视口坐标，Clickjacking 对齐用）与 `eval`（页面上下文 JS 求值）动作；自动捕获 alert/print 等对话框到 `data.dialogs` 并关闭，避免页面脚本阻塞。
- **`evidence-read`**：支持 `evidence/` 前缀相对路径，允许读取交战目录下 `browser-session-*.json` 会话文件（无 `..` 穿越）。
- **`llm/router`**：新增 `CAMTY_LLM_TRANSIENT_RETRIES`（默认 `0` 保持 fail-fast），对上游 5xx / CF 1010 同候选短退避重试；监督脚本显式设为 4。

## 修复

- **规则门误伤**：`browser-action` 只读动作（`wait_selector`/`rect`/`extract_*`/`eval`）的 selector 不再参与 `http-delete-path` 匹配，避免测量删除按钮选择器时被拒。
- **verify 探针匹配**：`_run_verify` 同时搜索 summary、`data` 原始字符串值与 JSON 串，并支持去引号/空白的宽松匹配，修复 HTTP JSON 响应体（如 `{"correct":true}`）因引号转义导致 `expect: "correct":true` 永远不命中的问题。

## 文档与合规

- README / README.en / AGENTS 顶部加入醒目的合法授权与免责声明。
- 同步适配器数量（51）与测试计数（602 passed / 37 suites），CHANGES 增加 R12、R13 条目。
- 密钥、会话文件、交战日志等敏感数据纳入 `.gitignore`，不随仓库发布。

## 验证

- `python -m pytest tests/ -q` → **602 passed, 1 skipped**
- 新增测试：`tests/test_java_deser.py`（16）、`tests/test_race_fire.py`（6）、`tests/test_collaborator.py`（4）、`tests/test_team_default.py`（6）及盲注/verify 回归用例。

## 下载

- `camty-0.2.0.pyz.zip`（21.4 MB，含全部适配器与监督脚本）
