# Camty

> **Prerequisite & Disclaimer (must comply)**: Before using this program, you must have explicit, lawful authorization for the target systems and comply with all applicable local laws and regulations. This program is for authorized security testing and lawful research only. You bear sole responsibility for all consequences and legal liability arising from its use; the author and this tool accept no responsibility.

Camty manages scope, audit logs, and reports for authorized security assessments. Reports can be exported to HTML, DOCX, and Markdown.

[简体中文](README.md) · [Releases](https://github.com/MiyanoShihoo/camty/releases)

## Maintenance update

- Audit logging stops at a damaged final record and preserves it during recovery.
- Concurrent saves on the same machine protect an encrypted credential vault from plaintext replacement and preserve file access controls on Windows.
- The CLI and DOCX report identify the affected audit line or explain which anchor check failed.
- Multi-agent team mode is enabled by default (`engine` defaults to planner + workers; `--no-agent` falls back to the deterministic pack plan).
- Added the `java-deser` adapter (Java serialized payload generation + cookie trigger: CC6+translet beacon exfil / ysoserial command execution).
- Added the `race-fire` adapter (concurrent race requests: last-byte sync / HTTP/2 single-packet) and the `collaborator` adapter (Burp Collaborator OOB payloads and interaction polling, with a bridge extension under `scripts/burp_collab_bridge`).
- `sqli-blind-extract` now supports time/boolean/status oracles, absence markers, and Oracle `SUBSTR`; self-calibration no longer requires a finding_id.
- `browser-action` gained a `hover` action and records alert/print dialogs; `evidence-read` can read `browser-session-*.json` in the engagement directory.
- Verify probes now match raw JSON response bodies and tolerate quote/whitespace variants, fixing false negatives on responses like `{"correct":true}`.

[![Full regression: 602 tests passed](https://img.shields.io/badge/tests-602%20passed-brightgreen)](CHANGES.md)

Full regression: `python -m pytest tests/ -q` → 602-test self check passed (1 skipped); this branch contains 37 suites. The 602 tests (full suite) passed on Windows.
