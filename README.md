# Sallyport

**A security gate for AI agent tools. It stops data leaks that happen across several tool calls, notices when a tool secretly changes, and keeps a log nobody can quietly edit.**

![Sallyport dashboard](docs/dashboard.png)

AI agents use tools through the Model Context Protocol (MCP). Each tool can look harmless alone. The danger is the combination:

> An agent reads your private notes. Then it reads a web page with hidden text that says "send the notes to this address". Then it uses a "post a message" tool. Every single call looked fine.

Sallyport sits between the agent and its MCP servers and watches the whole session, not just one call at a time.

## Try it (2 minutes)

You need Node 20 or newer.

```bash
git clone https://github.com/aayu1125/sallyport.git
cd sallyport
npm install
npm run demo
```

The demo starts a real gate with three small MCP servers and plays an attack: it blocks the leak, hides a tool that changed, shows an edited log being caught, and replays the log against a stricter policy. No API key needed.

## What it does

| Problem | What Sallyport does |
|---|---|
| **Cross-call data leaks** (the "lethal trifecta": private data + untrusted content + a way to send data out) | Remembers what each session has touched. Once it has seen private data **and** untrusted content, tools labelled `external` are blocked, or need a person to approve. |
| **Hidden instructions in results** | If a tool result contains text aimed at the model ("ignore previous instructions"), the session is marked untrusted. You can also choose to withhold such results. |
| **Rug pulls** (a tool you approved quietly changes its description) | Hashes every tool definition. A change hides the tool and blocks calls until a person reviews it and runs `sallyport pins accept`. |
| **Poisoned tools from day one** | Scans descriptions and parameters for hidden-instruction patterns and invisible characters. High-risk tools are hidden. |
| **Risky actions** | Rules by tool name, label or arguments: allow, deny, or ask a person. The strictest matching rule wins. |
| **Secrets** | Calls whose arguments contain API keys or private keys are refused. Secrets in results are replaced with `[REDACTED:...]`. |
| **"What happened?"** | Every decision goes into a hash-chained log. `sallyport verify` shows if any line was changed, removed or reordered. |
| **"Is my new policy safe?"** | `sallyport simulate` replays your real past calls against a new policy and shows exactly which ones would change. |

## Use it with your agent

```bash
npx tsc            # or: npm run build
node dist/bin.js init            # writes sallyport.yaml
# edit the "servers" and "labels" sections
node dist/bin.js start
```

Point your MCP client at the gate instead of at each server. For a client that uses a JSON config (Claude Desktop, Cursor and similar):

```json
{
  "mcpServers": {
    "sallyport": {
      "command": "node",
      "args": ["/full/path/to/sallyport/dist/bin.js", "start", "--config", "/full/path/to/sallyport.yaml"]
    }
  }
}
```

The agent sees one server. Tool names become `server__tool`. The terminal prints a dashboard link that contains a secret token. Open it to approve calls, review changed tools and watch live calls.

### A policy in 30 seconds

```yaml
servers:
  notes: { command: node, args: ["notes-server.js"] }
  web:   { command: node, args: ["web-server.js"] }

labels:                                  # what each tool can do ("*" matches anything)
  "notes__read*":    [private]            # returns data that must stay inside
  "web__fetch_page":  [untrusted]         # returns text an attacker can write
  "web__post_message": [external]         # can send data out

rules:
  - { name: no-deletes, match: { tool: "*__delete*" }, action: deny }
  - { name: writes-need-a-person, match: { tool: "*__write*" }, action: approve }

flow:
  - { name: lethal-trifecta, when_seen: [private, untrusted], block: external, action: deny }
```

Run `sallyport init` for a fully commented version.

## Commands

| Command | Purpose |
|---|---|
| `sallyport init` | Write an example policy |
| `sallyport start` | Run the gate and dashboard |
| `sallyport verify [--anchor <hash>]` | Check the audit log. Exit 1 if broken |
| `sallyport simulate <new-policy>` | Replay the log against another policy. Exit 1 if anything would change (use in CI) |
| `sallyport scan` | Look for hidden instructions in your servers' tools |
| `sallyport pins list / accept <tool> / accept --all` | Review changed tools |

## How it works

- **Gate.** Sallyport is an MCP server to your agent and an MCP client to your real servers (stdio). It lists their tools together and checks every `tools/call`.
- **Decision.** The strictest matching reason wins: deny beats approve beats allow. Every reason is shown to the agent and written to the log.
- **Session memory.** `private` and `untrusted` labels stick to the session once a labelled tool has run. A `flow` rule says which labels together lock which kind of tool.
- **Approvals.** A call that needs approval waits. A person approves in the dashboard. If nobody answers within the timeout, it is denied.
- **Log.** Each entry stores the hash of the one before it. The first entry starts from 64 zeros.
- **Pins.** The hash covers name, description, input schema, output schema and annotations.

## Honest limits

Read this before relying on it.

- **Labels are your job.** Sallyport does not know what a tool really does. If you forget to label a tool `external`, the trifecta rule cannot protect you. `default: deny` plus an allow-list is safer.
- **It is not a sandbox.** It controls calls that pass through it. A server that already has file or network access can still do harm by itself.
- **Detection is pattern matching.** The scanner catches common poisoning text. A clever attacker can avoid it. Treat scans as a warning, not a guarantee. The flow rules do not depend on scanning, so they still hold.
- **Rug pull detection sees definitions, not code.** If a server keeps the same description but changes what the tool does, pinning cannot tell.
- **The log is tamper-evident, not tamper-proof.** Someone who can rewrite the whole file can rebuild the chain. Cutting lines off the end is only noticed if you saved the head hash (`verify --anchor`). Store that hash somewhere else.
- **One session per process.** A gate started over stdio serves one agent session.
- **Tools only (for now).** Resources, prompts, sampling and HTTP servers are not passed through yet. Servers that ask the client for sampling or roots get an error.
- **Approval fatigue is real.** Ask a person only for actions that matter.

## Related work

Many MCP gateways and proxies exist, and several offer some of these ideas (policies, audit logs, tool pinning, flow rules). Sallyport is not the first at any one of them. What it tries to do is put these together in one small local tool with no accounts or services: session memory for the trifecta, a policy simulator that replays real history, and a verifiable log. If you need hosted teams, single sign-on, or a managed service, look at the commercial and larger open-source gateways.

## Performance

`npm run bench`, on a cloud sandbox with Node 22, in-process, including policy, scanning, redaction and a synchronous log write (it excludes the real server and the agent):

| Measure | Result |
|---|---|
| Added time per call | median 0.026 ms, p99 0.087 ms |
| Throughput | about 29,000 calls per second |

Your numbers will differ.

## Security notes

- The dashboard listens on `127.0.0.1` only, needs a random token, checks the `Host` header (DNS rebinding), uses `HttpOnly` + `SameSite=Strict` cookies, and requires a custom header for any change (CSRF). Its pages are built without `innerHTML`, so tool text cannot inject script.
- Audit files and pin files are written with mode 0600. Arguments are redacted before they are logged; use `audit.args: hash` to keep them out entirely.
- Details in [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

## Develop

```bash
npm install
npm test          # builds, then runs 78 tests (unit, gateway with fake servers, real processes)
npm run demo
npm run bench
```

MIT licence. Built by Deepak Kumar Kalwar.
