# Camty

> **使用前提与免责声明（必须遵守）**：使用本程序前，必须确保已获得目标系统的明确、合法授权，并遵守所在国家/地区的法律法规。本程序仅限授权安全测试与合法研究使用。因使用本程序产生的一切后果与法律责任均由使用者自行承担，与本作者及本工具无关。

Camty 用于管理授权安全评估的项目范围、审计日志和评估报告，支持导出 HTML、DOCX 和 Markdown。

[English](README.en.md) · [版本更新](https://github.com/MiyanoShihoo/camty/releases)

## 本次维护更新

- 审计日志遇到损坏的尾行时会停止追加，恢复时保留原始记录。
- 同机多进程保存密钥时，已有密钥库可防止明文覆盖；Windows 上会保留文件读取权限。
- 命令行和 DOCX 报告会指出审计异常所在的行，或说明哪项锚点校验失败。
- 多智能体引擎默认启用（`engine` 默认 planner + workers；`--no-agent` 退回确定性 pack plan）。
- 新增 `java-deser` 适配器（Java 反序列化载荷生成与 Cookie 触发：CC6+translet 信标外带 / ysoserial 命令执行）。
- verify 探针支持 JSON 响应体原始字符串与宽松匹配，修复 `{"correct":true}` 类响应误判。

[![全量回归：590 项测试通过](https://img.shields.io/badge/tests-590%20passed-brightgreen)](CHANGES.md)

全量回归：`python -m pytest tests/ -q` → 590 项自检全部通过；本分支包含 35 个套件。
