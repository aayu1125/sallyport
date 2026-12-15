# Changelog

## 0.1.0

- Gate for stdio MCP servers: one namespaced tool list, checks on every `tools/call`.
- Policy (YAML): labels, rules, flow rules, rate limit, secret blocking and redaction.
- Session memory that blocks the private + untrusted + outbound pattern.
- Tool pinning (trust on first use or strict) with rug pull detection.
- Scanner for hidden instructions in tool definitions and results.
- Human approval from a local dashboard.
- Hash-chained audit log with `verify` and anchors.
- `simulate` to replay past calls against a new policy.
