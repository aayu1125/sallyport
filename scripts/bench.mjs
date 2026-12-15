// Measures how much time the gate adds to a tool call, against a server that answers instantly.
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ApprovalManager, AuditLog, Gateway, PinStore, parsePolicy } from "../dist/index.js";

const N = Number(process.env.CALLS ?? 20000);
const policy = parsePolicy(`
labels: { "t__read": [private], "t__fetch": [untrusted], "t__post": [external] }
rules: [ { name: nodel, match: { tool: "*__delete*" }, action: deny } ]
flow: [ { name: f, when_seen: [private, untrusted], block: external } ]
`);
const dir = mkdtempSync(join(tmpdir(), "sp-bench-"));
const def = (name) => ({ name, description: "A tool.", inputSchema: { type: "object" } });
const up = { name: "t", tools: [def("read"), def("fetch"), def("post")], refresh: async () => up.tools, call: async () => ({ content: [{ type: "text", text: "hello world, a small result" }] }), close() {} };
const gw = new Gateway({ policy, upstreams: [up], audit: new AuditLog(join(dir, "a.jsonl")), pins: new PinStore(join(dir, "p.json")), approvals: new ApprovalManager(1000) });

const direct = [], gated = [];
for (let i = 0; i < 500; i++) { await gw.callTool("t__read", { i }); }
for (let i = 0; i < N; i++) {
  let t = performance.now(); await up.call("read", { i }, 1); direct.push(performance.now() - t);
  t = performance.now(); await gw.callTool("t__read", { i, note: "some argument text" }); gated.push(performance.now() - t);
}
const pct = (a, p) => { const s = [...a].sort((x, y) => x - y); return s[Math.floor(s.length * p)]; };
const total = gated.reduce((a, b) => a + b, 0);
console.log(JSON.stringify({
  node: process.version, calls: N,
  gatedMs: { p50: +pct(gated, 0.5).toFixed(3), p95: +pct(gated, 0.95).toFixed(3), p99: +pct(gated, 0.99).toFixed(3) },
  directMs: { p50: +pct(direct, 0.5).toFixed(4) },
  callsPerSecond: Math.round(N / (total / 1000)),
  note: "in-process, includes policy, scanning, redaction and a synchronous audit-log write; excludes the real server and the agent",
}, null, 2));
