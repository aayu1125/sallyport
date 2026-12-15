import { existsSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { readEntries, verifyAudit } from "./audit.js";
import { PinStore } from "./pins.js";
import { loadPolicy, PolicyError } from "./policy.js";
import { startRuntime, stateDir } from "./runtime.js";
import { scanToolDefinition, worst } from "./scan.js";
import { simulate } from "./simulate.js";
import { serveStdio } from "./stdio.js";
import { StdioUpstream } from "./upstream.js";
import { VERSION } from "./gateway.js";
import { INIT_POLICY } from "./template.js";

export interface Io { out: (s: string) => void; err: (s: string) => void }
const stdIo: Io = { out: (s) => process.stdout.write(s + "\n"), err: (s) => process.stderr.write(s + "\n") };

const HELP = `Sallyport ${VERSION}: a security gate for MCP tool calls

Usage: sallyport <command> [options]

Commands
  init                     Write an example sallyport.yaml
  start                    Run the gate. Your agent talks to it over stdio.
  verify                   Check that the audit log was not changed
  simulate <new-policy>    Replay the audit log against a different policy
  scan                     Look for hidden instructions in the tools of your servers
  pins list | accept <tool> | accept --all
                           Review tools whose definition changed

Common options
  -c, --config <file>      Policy file (default: sallyport.yaml)
  --ui-port <n>            Dashboard port (default from policy, 4319; 0 = any free port)
  --no-ui                  Do not start the dashboard
  --anchor <hash>          With verify: the head hash you saved earlier
  --json                   With verify, simulate, scan: machine-readable output

Exit codes: 0 ok, 1 problem found (broken log, blocked changes, high-risk tool), 2 wrong usage`;

interface Args { cmd: string; rest: string[]; flags: Map<string, string | true> }

function parseArgs(argv: string[]): Args {
  const flags = new Map<string, string | true>();
  const rest: string[] = [];
  const takesValue = new Set(["config", "c", "ui-port", "anchor"]);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a.startsWith("-") && a.length > 1) {
      const key = a.replace(/^-+/, "");
      if (takesValue.has(key)) flags.set(key === "c" ? "config" : key, argv[++i] ?? "");
      else flags.set(key, true);
    } else rest.push(a);
  }
  const [cmd = "help", ...tail] = rest;
  return { cmd, rest: tail, flags };
}

export async function main(argv: string[], io: Io = stdIo): Promise<number> {
  const a = parseArgs(argv);
  if (a.cmd === "help" || a.flags.has("help") || a.flags.has("h")) { io.out(HELP); return 0; }
  if (a.cmd === "version" || a.flags.has("version")) { io.out(VERSION); return 0; }
  const configPath = typeof a.flags.get("config") === "string" ? (a.flags.get("config") as string) : "sallyport.yaml";
  const json = a.flags.has("json");

  try {
    switch (a.cmd) {
      case "init": {
        if (existsSync(configPath)) { io.err(`${configPath} already exists. Delete it first if you want a fresh one.`); return 2; }
        writeFileSync(configPath, INIT_POLICY);
        io.out(`Wrote ${configPath}. Edit the "servers" section, then run: sallyport start`);
        return 0;
      }
      case "start": {
        const policy = loadPolicy(configPath);
        const portFlag = a.flags.get("ui-port");
        const run = await startRuntime(policy, {
          uiPort: typeof portFlag === "string" && portFlag !== "" ? Number(portFlag) : undefined,
          noUi: a.flags.has("no-ui"),
          log: (l) => io.err(`[sallyport] ${l}`),
        });
        if (run.uiUrl) io.err(`[sallyport] Dashboard: ${run.uiUrl}`);
        io.err(`[sallyport] Ready. Session ${run.gateway.session.id}. Audit log: ${policy.audit.path}`);
        const stop = () => { void run.stop().then(() => process.exit(0)); };
        process.on("SIGINT", stop); process.on("SIGTERM", stop);
        await serveStdio(run.gateway);
        await run.stop();
        return 0;
      }
      case "verify": {
        const policyPath = existsSync(configPath) ? configPath : null;
        const path = a.rest[0] ?? (policyPath ? resolve(loadPolicy(policyPath).audit.path) : resolve(".sallyport/audit.jsonl"));
        const anchor = typeof a.flags.get("anchor") === "string" ? (a.flags.get("anchor") as string) : undefined;
        const r = verifyAudit(path, anchor);
        if (json) io.out(JSON.stringify(r));
        else if (r.ok) io.out(`OK: ${r.entries} entries, chain intact.\nHead hash (save this somewhere safe to detect cut-off logs): ${r.head}`);
        else io.out(`BROKEN${r.brokenAt ? ` at entry ${r.brokenAt}` : ""}: ${r.reason}`);
        return r.ok ? 0 : 1;
      }
      case "simulate": {
        const next = a.rest[0];
        if (!next) { io.err("Usage: sallyport simulate <new-policy.yaml> [--config current.yaml]"); return 2; }
        const cur = loadPolicy(configPath);
        const candidate = loadPolicy(next);
        const entries = readEntries(resolve(cur.audit.path)).filter((e) => e.seq > 0);
        if (!entries.length) { io.err("The audit log is empty. Use the gate for a while first."); return 2; }
        const res = simulate(entries, candidate);
        if (json) { io.out(JSON.stringify(res)); return res.rows.length ? 1 : 0; }
        io.out(`Replayed ${res.total} past calls against ${next}`);
        io.out(`  same result: ${res.unchanged}`);
        const s = res.summary;
        io.out(`  would be blocked now: ${s.newly_denied + s.tightened}   would need approval: ${s.newly_needs_approval}   would be allowed now: ${s.newly_allowed + s.relaxed}`);
        for (const r of res.rows.slice(0, 40)) io.out(`  #${r.seq} ${r.tool}: ${r.was} -> ${r.now}  (${r.why})`);
        if (res.rows.length > 40) io.out(`  ... and ${res.rows.length - 40} more (use --json)`);
        if (entries.some((e) => e.args === undefined)) io.out("Note: some entries have no stored arguments, so rules that look at arguments could not be checked for them.");
        return res.rows.length ? 1 : 0;
      }
      case "scan": {
        const policy = loadPolicy(configPath);
        let high = 0;
        const report: unknown[] = [];
        for (const [name, cfg] of Object.entries(policy.servers)) {
          const u = new StdioUpstream(name, cfg);
          try { await u.start(); } catch (e) { io.err(`${name}: could not start (${(e as Error).message})`); u.close(); continue; }
          for (const t of u.tools) {
            const f = scanToolDefinition(t);
            const w = worst(f);
            if (w === "high") high++;
            report.push({ tool: `${name}__${t.name}`, risk: w, findings: f });
            if (!json) io.out(`${w === "high" ? "HIGH  " : w === "medium" ? "MEDIUM" : w ? "LOW   " : "ok    "} ${name}__${t.name}${f.length ? "  " + f.map((x) => x.id).join(", ") : ""}`);
          }
          u.close();
        }
        if (json) io.out(JSON.stringify(report));
        else io.out(high ? `${high} tool(s) look dangerous. Sallyport will hide them while you run "start".` : "No high-risk text found. (This is a pattern check, not a guarantee.)");
        return high ? 1 : 0;
      }
      case "pins": {
        const policy = loadPolicy(configPath);
        const store = new PinStore(resolve(stateDir(policy), "pins.json"));
        const sub = a.rest[0];
        if (sub === "list" || !sub) {
          const all = store.all();
          const names = Object.keys(all).sort();
          if (!names.length) io.out("No tools pinned yet. Run \"sallyport start\" first.");
          for (const n of names) { const r = all[n]!; io.out(`${r.pending ? "CHANGED   " : r.accepted ? "accepted  " : "unreviewed"} ${n}`); if (r.pending) { io.out(`    was: ${r.description.slice(0, 200)}`); io.out(`    now: ${r.pending.description.slice(0, 400)}`); } }
          return Object.values(all).some((r) => r.pending || !r.accepted) ? 1 : 0;
        }
        if (sub === "accept") {
          if (a.flags.has("all")) { io.out(`Accepted ${store.acceptAll()} tool(s).`); return 0; }
          const t = a.rest[1];
          if (!t) { io.err("Usage: sallyport pins accept <server__tool> | --all"); return 2; }
          if (!store.accept(t)) { io.err(`Unknown tool: ${t}`); return 2; }
          io.out(`Accepted ${t}. Its current definition is now trusted.`);
          return 0;
        }
        io.err("Usage: sallyport pins list | accept <tool> | accept --all");
        return 2;
      }
      default:
        io.err(`Unknown command "${a.cmd}".\n\n${HELP}`);
        return 2;
    }
  } catch (e) {
    io.err(e instanceof PolicyError ? e.message : `Error: ${(e as Error).message}`);
    return e instanceof PolicyError ? 2 : 1;
  }
}

