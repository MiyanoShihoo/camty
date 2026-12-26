# Camty

Camty is a human-in-the-loop engagement workbench for red teams and security assessment teams. It organizes scope, tasks, evidence, and reports per engagement, and works from both the command line and a browser console.

[简体中文](README.md) · [Releases](https://github.com/MiyanoShihoo/camty/releases)

## Capabilities

- **Multi-agent engagement engine**: a planner maintains the attack-chain todo list and dispatches intents, multiple workers execute in parallel, and a retester independently verifies finding status. Supports step budgets, resume from checkpoints, process traces, and cross-worker trace search.
- **Evidence ledger and audit**: findings are recorded with lineage, exploitation actions must cite verified findings, and every action is written to a tamper-evident hash-chained audit log with `camty audit` verification and anchor checks.
- **Dual graphs**: an exploration graph (goal / intent / fact / finding / retest nodes and lineage edges) and an asset graph (domain / subdomain / host / service / endpoint with test coverage) run through the whole engagement.
- **Tool adapters**: 50+ built-in adapters covering recon, browser interaction, injection probes, blind SQL extraction, deserialization, race conditions, authorization probing, hash cracking, AD/internal, C2, white-box audit, asset sync, and reporting. Tool availability is probed automatically and custom executable paths can be registered.
- **LLM routing**: routes by recon / decide / report role to different providers, supports openai, responses, anthropic, and google protocols, with pool failover, rate-limit backoff, and circuit breaking; providers can be added, edited, and tested from the console.
- **Safety guardrails**: deny-by-default scope allowlist, asset intercept rules (global and per-task allow/block), built-in destructive-rule blocking, pre-authorization and panel approval queue, LLM fallback approval, and operator constraints injected into prompts.
- **Reports and delivery**: export HTML, DOCX, and Markdown reports; notifications support webhook / Feishu / DingTalk / WeCom / Telegram with channel management and delivery history.

## Console

The browser console (`camty panel`, default port 47232) provides 20+ tabs:

- **Engagement views**: dashboard (stat cards, live activity SSE feed, goals and constraints), chat (read-only side questions), tasks, findings (detail drawer, retest, edit), traffic replay, tool execution, asset topology, exploration graph, blackboard, work chat.
- **Platform views**: workspace file manager, asset sync (ScopeSentry), LLM recording (request / response / latency / token replay), LLM configuration, agent management (prompt overrides, versions, triggers), MCP server management (HTTP / SSE / stdio), skill library and file management, tool readiness and description overrides, notifications, intercept rules (built-in rules, asset intercept, scope allowlist, pre-authorization), approval records, audit and runtime logs, system configuration.
- **Interaction**: command palette (Ctrl+K), dark and light themes, collapsible sidebar, engine launch dialog, inline filterable and paginated tables.

## CLI

```bash
python -m camty keys set ...                 # configure an LLM provider
python -m camty run engagements/a.yaml --phase <phase_id>
python -m camty auto engagements/a.yaml      # full chain + checkpoints + report
python -m camty engine engagements/a.yaml    # multi-agent engine (planner + workers by default)
python -m camty report engagements/a.yaml --format html
python -m camty audit engagements/a.yaml     # verify the audit hash chain
python -m camty retest engagements/a.yaml --finding F-001
python -m camty goals "assess the web app at example.com"
python -m camty ask engagements/a.yaml "what is the most severe finding?"
python -m camty panel                        # start the browser console
```

## Data and configuration

- Engagement config: `engagements/<name>.yaml` (scope, pack, constraints, objective, notify)
- Engagement data: `engagements/<name>/` (ledger, audit, evidence, traffic, state db)
- Packs and knowledge: `packs/`, `playbooks/`, `skills/`
- Platform database: `~/.camty/platform.db` (agents, MCP, notify channels, task templates, conversations, recording, intercept rules, settings)
- Credential vault: `keys.json` (encrypted with `CAMTY_MASTER_KEY` when set)

[![Full regression: 641 tests passed](https://img.shields.io/badge/tests-641%20passed-brightgreen)](https://github.com/MiyanoShihoo/camty/releases)

Full regression: `python -m pytest tests/ -q` → 641-test self check passed (1 skipped); this branch contains 38 suites. The 641 tests (full suite) passed on Windows.
