# Camty

Camty manages scope, audit logs, and reports for authorized security assessments. Reports can be exported to HTML, DOCX, and Markdown.

[简体中文](README.md) · [Releases](https://github.com/MiyanoShihoo/camty/releases)

## Maintenance update

- Audit logging stops at a damaged final record and preserves it during recovery.
- Concurrent saves on the same machine protect an encrypted credential vault from plaintext replacement and preserve file access controls on Windows.
- The CLI and DOCX report identify the affected audit line or explain which anchor check failed.

[![61 tests (Windows maintenance regression) passed](https://img.shields.io/badge/maintenance%20tests-61%20passed-brightgreen)](CHANGES.md)

The 61-test self check for these fixes passed on Windows. This branch contains 33 suites.
