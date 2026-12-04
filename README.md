# Camty

Camty 用于管理授权安全评估的项目范围、审计日志和评估报告，支持导出 HTML、DOCX 和 Markdown。

[English](README.en.md) · [版本更新](https://github.com/MiyanoShihoo/camty/releases)

## 本次维护更新

- 审计日志遇到损坏的尾行时会停止追加，恢复时保留原始记录。
- 同机多进程保存密钥时，已有密钥库可防止明文覆盖；Windows 上会保留文件读取权限。
- 命令行和 DOCX 报告会指出审计异常所在的行，或说明哪项锚点校验失败。

[![维护回归：61 项测试通过](https://img.shields.io/badge/maintenance%20tests-61%20passed-brightgreen)](CHANGES.md)

本次修复的 61 项自检在 Windows 上通过。本分支包含 33 个套件。
