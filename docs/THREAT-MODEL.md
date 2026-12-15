# Threat model

What Sallyport tries to stop, and what it does not.

| # | Threat | What Sallyport does | Gap |
|---|---|---|---|
| 1 | **Indirect prompt injection leads to data theft** (private read, then untrusted read, then outbound call) | Session labels plus `flow` rules block outbound tools after both legs were seen | Works only for tools you labelled |
| 2 | **Tool poisoning** (instructions inside a tool description or parameter text) | Scans text and hides high-risk tools | Pattern matching can be avoided |
| 3 | **Rug pull** (description changes after approval) | Hash pin per tool. Changed tools are hidden and blocked until a person accepts | Same description, different code: not visible |
| 4 | **Instructions inside tool results** | Taints the session, optionally withholds the result | Pattern matching can be avoided |
| 5 | **Secrets leaving in arguments** | Refuses calls with known key formats | Unknown secret formats pass |
| 6 | **Secrets coming back in results** | Redacts known formats before the agent sees them | Same |
| 7 | **Destructive actions** | Rules: deny or ask a person | Needs good rules |
| 8 | **Runaway loops** | `calls_per_minute` limit | Per session only |
| 9 | **Someone hides what the agent did** | Hash-chained log, `verify`, optional anchor | Whole-file rewrite is possible without an anchor |
| 10 | **A web page attacks the dashboard** (CSRF, DNS rebinding, XSS) | Token, Host check, custom header for writes, no `innerHTML`, strict CSP | Anyone who can read the terminal link has full control |
| 11 | **Approval flooding** | Approvals expire and deny by default | A tired person may click yes |
| 12 | **A malicious MCP server attacks the gate** | Result size limit, timeouts, upstream requests from the server (sampling, roots) are refused | A server can still crash itself or hang until the timeout |

Out of scope: sandboxing servers, protecting the model itself, network egress control, multi-user authentication.
