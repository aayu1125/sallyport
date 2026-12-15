import type { AuditEntry } from "./audit.js";
import { evaluate, namespaced, recordCall, Session, type Action, type Policy } from "./policy.js";

export interface SimRow {
  seq: number;
  tool: string;
  was: Action;
  now: Action;
  why: string;
  change: "same" | "newly_denied" | "newly_needs_approval" | "newly_allowed" | "relaxed" | "tightened";
}

export interface SimResult {
  total: number;
  unchanged: number;
  skipped: number;
  rows: SimRow[];
  summary: Record<"newly_denied" | "newly_needs_approval" | "newly_allowed" | "relaxed" | "tightened", number>;
}

const rank: Record<Action, number> = { allow: 0, approve: 1, deny: 2 };

/**
 * Replay a recorded audit log against a different policy.
 * Shows which past calls would have been treated differently, before you roll the policy out.
 * Needs arguments in the log (audit.args: redacted); entries that only stored a hash cannot be matched on arguments.
 */
export function simulate(entries: AuditEntry[], policy: Policy): SimResult {
  const sessions = new Map<string, Session>();
  const rows: SimRow[] = [];
  const summary = { newly_denied: 0, newly_needs_approval: 0, newly_allowed: 0, relaxed: 0, tightened: 0 };
  let unchanged = 0;
  let skipped = 0;

  for (const e of entries) {
    if (!e.server || !e.tool) { skipped++; continue; }
    let s = sessions.get(e.session);
    if (!s) { s = new Session(e.session); sessions.set(e.session, s); }
    const call = { server: e.server, tool: e.tool, args: e.args ?? {} };
    // A tool blocked because its definition changed stays blocked whatever the policy says.
    if (e.reasons.some((r) => r.source === "quarantine")) { unchanged++; continue; }
    const d = evaluate(policy, s, call, Date.parse(e.ts) || Date.now());
    // Quarantine and result scanning happened at run time and are not part of the policy file.
    const was: Action = e.decision;
    if (d.action === "allow" || d.action === "approve") {
      const extra = e.findings?.length ? ["untrusted"] : [];
      if (e.outcome !== "denied" || d.action === "approve") recordCall(policy, s, call, extra, Date.parse(e.ts) || Date.now());
    }
    if (d.action === was) { unchanged++; continue; }
    let change: SimRow["change"];
    if (rank[d.action] > rank[was]) change = d.action === "deny" ? (was === "allow" ? "newly_denied" : "tightened") : "newly_needs_approval";
    else change = d.action === "allow" ? (was === "deny" ? "newly_allowed" : "relaxed") : "relaxed";
    summary[change as keyof typeof summary]++;
    const top = d.reasons.filter((r) => r.action === d.action)[0] ?? d.reasons[0];
    rows.push({ seq: e.seq, tool: namespaced(e.server, e.tool), was, now: d.action, why: top ? `${top.name}: ${top.detail}` : "No rule applies", change });
  }
  return { total: entries.length, unchanged, skipped, rows, summary };
}
