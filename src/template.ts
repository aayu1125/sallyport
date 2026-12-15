export const INIT_POLICY = `# Sallyport policy. Edit the servers, then run: sallyport start
version: 1

# The MCP servers you want to put behind the gate.
servers:
  notes:
    command: npx
    args: ["-y", "@modelcontextprotocol/server-filesystem", "."]

# Describe what each tool can do. Tool names are "<server>__<tool>". * matches anything.
#   private    = returns data that must not leave
#   untrusted  = returns content an attacker can write (web pages, issues, emails)
#   external   = can send data out (HTTP, email, posting, writing public files)
labels:
  "notes__read*": [private]
  "notes__list*": [private]

# What to do when no rule matches: allow, deny or approve.
default: allow

rules:
  - name: no-deletes
    match: { tool: "*__delete*" }
    action: deny
    reason: Deleting is never allowed through the agent.
  - name: writes-need-a-person
    match: { tool: "*__write*" }
    action: approve

# Memory across one session. If the agent has seen private data AND untrusted content,
# it may not use any tool that can send data out. This breaks the "lethal trifecta".
flow:
  - name: lethal-trifecta
    when_seen: [private, untrusted]
    block: external
    action: deny

limits:
  calls_per_minute: 60

secrets:
  block_in_args: true      # refuse calls whose arguments contain API keys, tokens, private keys
  redact_results: true     # hide secrets found in results

results:
  injection: taint         # off | taint | deny. "taint" marks the session untrusted when a result contains instructions.

pins:
  mode: tofu               # tofu = trust a tool the first time you see it. strict = review every tool first.

audit:
  path: .sallyport/audit.jsonl
  args: redacted           # redacted | hash | none. "hash" or "none" keeps arguments out of the log.

ui:
  enabled: true
  port: 4319
`;
