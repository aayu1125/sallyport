import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";
import { sha256, stable } from "./util.js";

export const GENESIS = "0".repeat(64);

export interface AuditEntry {
  seq: number;
  ts: string;
  session: string;
  server: string;
  tool: string;
  args?: unknown;
  argsHash: string;
  decision: "allow" | "deny" | "approve";
  /** What actually happened. "denied" means it never reached the server. */
  outcome: "ok" | "error" | "denied" | "approved" | "timeout";
  approvedBy?: "human" | "timeout";
  reasons: Array<{ source: string; name: string; detail: string }>;
  durationMs: number;
  resultBytes?: number;
  redactions?: string[];
  findings?: string[];
  labelsAfter: string[];
  prevHash: string;
  hash: string;
}

export type NewEntry = Omit<AuditEntry, "seq" | "prevHash" | "hash">;

export function entryHash(e: Omit<AuditEntry, "hash">): string {
  return sha256(e.prevHash + stable(e));
}

export class AuditLog {
  private seq = 0;
  private prev = GENESIS;
  readonly recent: AuditEntry[] = [];

  constructor(readonly path: string, private readonly keepRecent = 500) {
    mkdirSync(dirname(path), { recursive: true });
    if (existsSync(path)) {
      const rows = readEntries(path);
      const last = rows[rows.length - 1];
      if (last) { this.seq = last.seq; this.prev = last.hash; }
      this.recent.push(...rows.slice(-keepRecent));
    }
  }

  get head(): string { return this.prev; }
  get count(): number { return this.seq; }

  append(e: NewEntry): AuditEntry {
    const base = { ...e, seq: this.seq + 1, prevHash: this.prev };
    const full: AuditEntry = { ...base, hash: entryHash(base) };
    appendFileSync(this.path, JSON.stringify(full) + "\n", { mode: 0o600 });
    this.seq = full.seq;
    this.prev = full.hash;
    this.recent.push(full);
    if (this.recent.length > this.keepRecent) this.recent.shift();
    return full;
  }
}

export function readEntries(path: string): AuditEntry[] {
  const text = readFileSync(path, "utf8");
  const out: AuditEntry[] = [];
  for (const line of text.split("\n")) {
    if (!line.trim()) continue;
    try { out.push(JSON.parse(line) as AuditEntry); } catch { out.push({ seq: -1 } as AuditEntry); }
  }
  return out;
}

export interface VerifyResult { ok: boolean; entries: number; head: string; brokenAt?: number; reason?: string; anchorOk?: boolean }

/**
 * Re-compute the whole hash chain. If someone edits, deletes or reorders a line, the chain breaks.
 * Cutting lines off the END cannot be seen from the file alone, so pass the head hash you saved earlier as `anchor`.
 */
export function verifyAudit(path: string, anchor?: string): VerifyResult {
  if (!existsSync(path)) return { ok: false, entries: 0, head: GENESIS, reason: "Audit file not found" };
  const rows = readEntries(path);
  let prev = GENESIS;
  let i = 0;
  for (const row of rows) {
    i++;
    if (row.seq !== i) return { ok: false, entries: rows.length, head: prev, brokenAt: i, reason: row.seq === -1 ? "A line is not valid JSON" : `Expected entry ${i} but found ${row.seq} (an entry was removed or reordered)` };
    if (row.prevHash !== prev) return { ok: false, entries: rows.length, head: prev, brokenAt: i, reason: "Link to the previous entry does not match" };
    const { hash, ...rest } = row;
    if (entryHash(rest) !== hash) return { ok: false, entries: rows.length, head: prev, brokenAt: i, reason: "Entry content was changed" };
    prev = hash;
  }
  const res: VerifyResult = { ok: true, entries: rows.length, head: prev };
  if (anchor !== undefined) {
    res.anchorOk = anchor === prev;
    if (!res.anchorOk) { res.ok = false; res.reason = "Head hash differs from the saved anchor (the end of the log may have been cut, or new entries were added)"; }
  }
  return res;
}
