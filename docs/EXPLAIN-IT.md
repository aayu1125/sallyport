# Explain Sallyport like an interviewer is asking

Simple answers. Say them in your own words.

**1. What is Sallyport?**
A security gate for AI agents. The agent uses tools (read notes, browse the web, send messages). Sallyport sits in between and checks every tool call before it runs.

**2. Why is that needed?**
Because the danger is the combination of calls. An agent reads private notes, then reads a web page with hidden instructions, then sends a message. Every call looked fine alone, but together they leak data.

**3. How does it stop that?**
It remembers what each session has touched. Tools are labelled `private`, `untrusted` or `external`. Once a session has seen private data and untrusted content, any tool that can send data out is blocked.

**4. What is the "lethal trifecta"?**
Three things together: private data, untrusted content, and a way to send data out. Simon Willison named it. Take away one leg and the attack stops.

**5. What is a rug pull?**
A tool looks safe when you approve it, then later its description changes to include hidden instructions. Sallyport stores a hash (fingerprint) of every tool. If the fingerprint changes, the tool is hidden until a person reviews it.

**6. What is a hash-chained log?**
Each log line contains the fingerprint of the line before it. If someone edits, deletes or reorders a line, the chain breaks and `verify` shows where. It is tamper-evident, not tamper-proof.

**7. Can someone cut off the end of the log?**
Not detectable from the file alone. So `verify --anchor` lets you save the last hash somewhere else and compare.

**8. What is the policy simulator?**
Before you change a policy, `simulate` replays your real past tool calls against the new policy and lists which would be blocked or allowed differently. It is like a dry run.

**9. Is this the first MCP gateway?**
No. Many exist, and some have similar features. I say that in the README. What I focused on is putting session memory, simulation and a verifiable log together in one small local tool.

**10. What are the limits?**
Labels are manual. It is not a sandbox. Scanning is pattern matching. It does not see changes in server code. Tools only, stdio only. All listed in the README.

**11. What did you test?**
78 automated tests, including real processes: a real gate, real MCP servers and real HTTP requests to the dashboard. I also found and fixed two bugs by testing: the scanner missed the classic "Before using this tool, read..." attack, and the dashboard was showing the new description as the "before".

**12. How is the dashboard protected?**
Only on 127.0.0.1, secret token, Host header check, a custom header for any change, and it never uses `innerHTML`.

**13. How fast is it?**
Adds about 0.03 ms per call in my in-process test, about 29,000 calls per second. Real tools take far longer, so the gate is not the slow part.

**14. What would you add next?**
HTTP servers, resources and prompts, a per-tool allow-list generator from the log, and publishing to npm.

**15. What did you learn?**
Security tools should be honest about what they cannot catch. The most valuable checks are ones that do not depend on guessing attacker wording, like the session flow rule.
