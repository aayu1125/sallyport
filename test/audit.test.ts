import { appendFileSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { AuditLog, GENESIS, verifyAudit, type NewEntry } from "../src/audit.js";
import { tmp } from "./helpers.js";

const entry = (n: number): NewEntry => ({ ts: new Date(1700000000000 + n).toISOString(), session: "s", server: "a", tool: `t${n}`, args: { n }, argsHash: "h", decision: "allow", outcome: "ok", reasons: [], durationMs: 1, labelsAfter: [] });

function logWith(n: number) {
  const path = join(tmp(), "audit.jsonl");
  const log = new AuditLog(path);
  for (let i = 1; i <= n; i++) log.append(entry(i));
  return { path, log };
}

describe("audit log", () => {
  it("chains entries from a fixed start", () => {
    const { log } = logWith(3);
    expect(log.count).toBe(3);
    expect(log.recent[0]!.prevHash).toBe(GENESIS);
    expect(log.recent[1]!.prevHash).toBe(log.recent[0]!.hash);
  });
  it("verifies an untouched log", () => {
    const { path, log } = logWith(5);
    const v = verifyAudit(path);
    expect(v).toMatchObject({ ok: true, entries: 5, head: log.head });
  });
  it("detects an edited entry", () => {
    const { path } = logWith(5);
    const lines = readFileSync(path, "utf8").trim().split("\n");
    lines[2] = lines[2]!.replace('"ok"', '"denied"');
    writeFileSync(path, lines.join("\n") + "\n");
    expect(verifyAudit(path)).toMatchObject({ ok: false, brokenAt: 3, reason: "Entry content was changed" });
  });
  it("detects a removed entry in the middle", () => {
    const { path } = logWith(5);
    const lines = readFileSync(path, "utf8").trim().split("\n");
    lines.splice(1, 1);
    writeFileSync(path, lines.join("\n") + "\n");
    expect(verifyAudit(path).ok).toBe(false);
  });
  it("detects reordered entries and garbage lines", () => {
    const { path } = logWith(4);
    const lines = readFileSync(path, "utf8").trim().split("\n");
    [lines[1], lines[2]] = [lines[2]!, lines[1]!];
    writeFileSync(path, lines.join("\n") + "\n");
    expect(verifyAudit(path).ok).toBe(false);
    appendFileSync(path, "not json\n");
    expect(verifyAudit(path).reason).toBeTruthy();
  });
  it("cannot see a cut-off tail alone, but can with a saved anchor", () => {
    const { path, log } = logWith(5);
    const anchor = log.head;
    const lines = readFileSync(path, "utf8").trim().split("\n").slice(0, 3);
    writeFileSync(path, lines.join("\n") + "\n");
    expect(verifyAudit(path).ok).toBe(true);
    const v = verifyAudit(path, anchor);
    expect(v.ok).toBe(false);
    expect(v.anchorOk).toBe(false);
  });
  it("continues the chain after a restart", () => {
    const { path } = logWith(2);
    const again = new AuditLog(path);
    again.append(entry(3));
    expect(verifyAudit(path)).toMatchObject({ ok: true, entries: 3 });
  });
  it("reports a missing file", () => {
    expect(verifyAudit("/nonexistent/audit.jsonl").ok).toBe(false);
  });
});
