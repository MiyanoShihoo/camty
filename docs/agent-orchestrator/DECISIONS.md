# DECISIONS — 本轮 grill 裁决

## D1 工具结果上限默认值 = 16000 字符，可用 CAMTY_TOOL_RESULT_LIMIT 覆盖 [AUTO_SELECTED]
- 挑战：为何不是无限？——LLM 上下文成本与单次工具输出噪声；16000 足以容纳典型页面/JSON，同时全文存 evidence 由 `evidence-read` 按需取。
- 截断形态：保持合法 JSON 信封（truncated 标记 + 预览），而非在 `json.dumps` 字符串中间切片（旧实现导致 worker 解析失败）。

## D2 僵尸 running 回收策略 = 启动时重置为 pending [AUTO_SELECTED]
- 理由：同一进程内 worker 异常由 `_worker` 捕获并标 blocked；库中残留 running 只可能来自上一进程死亡。重置 pending 让 `_drain_workers` 重新认领，且 transcript 保留支持续作。

## D3 预算参数保持默认 12 步 / 重派 2 次，仅开放环境变量 [AUTO_SELECTED]
- 理由：既有测试与实战节奏校准过；提高默认值属于策略调参，不阻塞可配置化目标。后续按实战再调。

## D4 通用 HTTP 工具不设 requires_finding / requires_confirm [AUTO_SELECTED]
- 理由：侦察与探测阶段需要自由请求；scope 校验 + 规则门 + 审计链已覆盖安全边界（适配器内部强制 `ctx.scope.require`）。

## D5 anthropic/responses 流式实现范围 [AUTO_SELECTED]
- 若实现成本可控：为两个协议补 SSE 解析并单测；否则至少保证流完整性校验与安全解析。实现者按代码事实判断并在报告说明。
