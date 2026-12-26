# Camty

Camty 是面向红队与安全评估团队的人机协同交战工作台：以交战（engagement）为单位组织范围、任务、证据与报告，支持命令行与浏览器控制台两种使用方式。

[English](README.en.md) · [版本发布](https://github.com/MiyanoShihoo/camty/releases)

## 核心能力

- **多智能体交战引擎**：规划者（planner）维护攻击链待办并派发意图，多个执行 worker 并行推进，复测 agent 独立验证漏洞状态；支持步数预算、断点续跑、过程留痕与跨 worker 过程检索。
- **证据台账与审计**：发现写入证据台账并记录派生血缘，利用类动作必须引用已验证发现；每个动作写入防篡改哈希链审计日志，支持 `camty audit` 验链与锚点校验。
- **双图态势**：探索图（目标 / 意图 / 事实 / 发现 / 复测节点与血缘边）与资产图（域名 / 子域 / 主机 / 服务 / 端点及测试覆盖）贯穿整个交战过程。
- **工具适配层**：内置 50+ 适配器，覆盖测绘、浏览器交互、注入探测、SQL 盲注提取、反序列化、竞速、越权探测、哈希破解、AD/内网、C2、白盒审计、资产同步与报告；工具可用性自动探测，支持注册自定义可执行文件路径。
- **LLM 路由**：按 recon / decide / report 角色路由到不同 Provider，支持 openai、responses、anthropic、google 四种协议，带连接池故障切换、限流退避与熔断；支持控制台增删改测。
- **安全护栏**：deny-by-default 范围白名单、资产拦截规则（全局与任务级 allow/block）、内置破坏性规则拦截、预授权与面板审批队列、LLM 兜底审批、操作约束注入。
- **报告与交付**：导出 HTML、DOCX、Markdown 报告；通知推送支持 webhook / 飞书 / 钉钉 / 企微 / Telegram，带渠道管理与投递记录。

## 控制台

浏览器控制台（`camty panel`，默认端口 47232）提供 20+ 页签：

- **交战视图**：仪表盘（统计卡、实时活动流 SSE、目标与约束）、对话（只读侧问）、任务、发现（详情抽屉、复测、编辑）、流量回放、工具执行、资产拓扑、探索图、黑板、自由对话。
- **平台视图**：工作空间文件管理、资产同步（ScopeSentry）、LLM 录制（请求/响应/耗时/Token 回放）、LLM 配置、Agent 管理（提示词覆盖、版本、触发器）、MCP 服务器管理（HTTP/SSE/stdio）、Skill 库与文件管理、工具就绪状态与说明覆盖、通知推送、拦截规则（内置规则、资产拦截、范围白名单、预授权）、审批记录、审计日志与运行时日志、系统配置。
- **交互**：命令面板（Ctrl+K）、深浅双主题、侧栏折叠、启动引擎弹窗、行内筛选分页表。

## 命令行

```bash
python -m camty keys set ...                 # 配置 LLM Provider
python -m camty run engagements/a.yaml --phase <phase_id>
python -m camty auto engagements/a.yaml      # 全链 + 断点 + 自动报告
python -m camty engine engagements/a.yaml    # 多智能体引擎（默认 planner + workers）
python -m camty report engagements/a.yaml --format html
python -m camty audit engagements/a.yaml     # 校验审计哈希链
python -m camty retest engagements/a.yaml --finding F-001
python -m camty goals "对 example.com 做 Web 评估"
python -m camty ask engagements/a.yaml "当前最严重的发现是什么"
python -m camty panel                        # 启动浏览器控制台
```

## 数据与配置

- 交战配置：`engagements/<name>.yaml`（范围、场景包、约束、目标、通知）
- 交战数据：`engagements/<name>/`（台账、审计、证据、流量、状态库）
- 场景包与知识库：`packs/`、`playbooks/`、`skills/`
- 平台库：`~/.camty/platform.db`（Agent、MCP、通知渠道、任务模板、对话、录制、拦截规则、设置）
- 密钥库：`keys.json`（支持 `CAMTY_MASTER_KEY` 加密）

[![全量回归：641 项测试通过](https://img.shields.io/badge/tests-641%20passed-brightgreen)](https://github.com/MiyanoShihoo/camty/releases)

全量回归：`python -m pytest tests/ -q` → 641 项自检全部通过（1 项跳过），包含 641 项测试；本分支包含 38 个套件。
