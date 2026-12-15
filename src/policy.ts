import { readFileSync } from "node:fs";
import { parse as parseYaml } from "yaml";
import { z } from "zod";
import { findSecrets } from "./redact.js";
import { globMatch, stable } from "./util.js";

const Action = z.enum(["allow", "deny", "approve"]);
export type Action = z.infer<typeof Action>;

const Rule = z.object({
  name: z.string().min(1),
  match: z.object({
    tool: z.string().optional(),
    server: z.string().optional(),
    label: z.string().optional(),
    args_regex: z.string().optional(),
  }).strict().refine((m) => Object.keys(m).length > 0, "a rule needs at least one match field"),
  action: Action,
  reason: z.string().optional(),
}).strict();

const Flow = z.object({
  name: z.string().min(1),
  when_seen: z.array(z.string()).min(1),
  block: z.string().min(1),
  action: z.enum(["deny", "approve"]).default("deny"),
  reason: z.string().optional(),
}).strict();

export const PolicySchema = z.object({
  version: z.literal(1).default(1),
  servers: z.record(z.object({
    command: z.string().min(1),
    args: z.array(z.string()).default([]),
    env: z.record(z.string()).default({}),
    cwd: z.string().optional(),
  })).default({}),
  labels: z.record(z.array(z.string())).default({}),
  default: Action.default("allow"),
  rules: z.array(Rule).default([]),
  flow: z.array(Flow).default([]),
  limits: z.object({ calls_per_minute: z.number().int().positive().optional(), max_result_bytes: z.number().int().positive().default(1_000_000) }).default({}),
  secrets: z.object({ block_in_args: z.boolean().default(true), redact_results: z.boolean().default(true), redact_pii: z.boolean().default(false) }).default({}),
  results: z.object({ injection: z.enum(["off", "taint", "deny"]).default("taint") }).default({}),
  pins: z.object({ mode: z.enum(["tofu", "strict"]).default("tofu"), quarantine_on_scan: z.boolean().default(true) }).default({}),
  approvals: z.object({ timeout_seconds: z.number().positive().default(120) }).default({}),
  audit: z.object({ path: z.string().default(".sallyport/audit.jsonl"), args: z.enum(["redacted", "hash", "none"]).default("redacted") }).default({}),
  ui: z.object({ enabled: z.boolean().default(true), port: z.number().int().min(0).max(65535).default(4319) }).default({}),
}).strict();

export type Policy = z.infer<typeof PolicySchema>;

export class PolicyError extends Error {}

export function parsePolicy(text: string, origin = "policy"): Policy {
  let raw: unknown;
  try { raw = parseYaml(text) ?? {}; } catch (e) { throw new PolicyError(`${origin}: not valid YAML (${(e as Error).message})`); }
  const res = PolicySchema.safeParse(raw);
  if (!res.success) {
    const lines = res.error.issues.map((i) => `  - ${i.path.join(".") || "(root)"}: ${i.message}`);
    throw new PolicyError(`${origin} has problems:\n${lines.join("\n")}`);
  }
  for (const r of res.data.rules) {
    if (r.match.args_regex) {
      try { new RegExp(r.match.args_regex); } catch { throw new PolicyError(`${origin}: rule "${r.name}" has an invalid args_regex`); }
    }
  }
  return res.data;
}

export function loadPolicy(path: string): Policy {
  let text: string;
  try { text = readFileSync(path, "utf8"); } catch { throw new PolicyError(`Cannot read policy file: ${path}`); }
  return parsePolicy(text, path);
}

/** What the engine remembers about one agent session. */
export class Session {
  readonly labels = new Set<string>();
  readonly callTimes: number[] = [];
  calls = 0;
  constructor(readonly id: string) {}
}

export interface Reason { source: "rule" | "flow" | "default" | "limit" | "secrets" | "quarantine" | "injection"; name: string; action: Action; detail: string }
export interface Decision { action: Action; reasons: Reason[] }

export interface CallInfo { server: string; tool: string; args: unknown }

const ORDER: Record<Action, number> = { allow: 0, approve: 1, deny: 2 };

export const namespaced = (server: string, tool: string): string => `${server}__${tool}`;

export function labelsFor(policy: Policy, full: string): string[] {
  const out = new Set<string>();
  for (const [glob, labels] of Object.entries(policy.labels)) if (globMatch(glob, full)) labels.forEach((l) => out.add(l));
  return [...out];
}

/**
 * Decide what to do with one tool call.
 * The strictest matching reason wins: deny beats approve, approve beats allow.
 */
export function evaluate(policy: Policy, session: Session, call: CallInfo, now = Date.now()): Decision {
  const full = namespaced(call.server, call.tool);
  const labels = labelsFor(policy, full);
  const argsText = stable(call.args ?? {});
  const reasons: Reason[] = [];
  let ruleMatched = false;

  for (const r of policy.rules) {
    const m = r.match;
    if (m.tool && !globMatch(m.tool, full)) continue;
    if (m.server && !globMatch(m.server, call.server)) continue;
    if (m.label && !labels.includes(m.label)) continue;
    if (m.args_regex && !new RegExp(m.args_regex, "i").test(argsText)) continue;
    ruleMatched = true;
    reasons.push({ source: "rule", name: r.name, action: r.action, detail: r.reason ?? `Matched rule "${r.name}"` });
  }

  for (const f of policy.flow) {
    if (!labels.includes(f.block)) continue;
    if (!f.when_seen.every((l) => session.labels.has(l))) continue;
    reasons.push({
      source: "flow", name: f.name, action: f.action,
      detail: f.reason ?? `This session has already handled ${f.when_seen.join(" + ")} content, and "${full}" can send data out (${f.block}).`,
    });
  }

  if (policy.secrets.block_in_args) {
    const found = findSecrets(argsText);
    if (found.length) reasons.push({ source: "secrets", name: "secret-in-arguments", action: "deny", detail: `The arguments contain a secret (${[...new Set(found)].join(", ")}).` });
  }

  const limit = policy.limits.calls_per_minute;
  if (limit) {
    const recent = session.callTimes.filter((t) => now - t < 60_000).length;
    if (recent >= limit) reasons.push({ source: "limit", name: "rate-limit", action: "deny", detail: `More than ${limit} calls in one minute.` });
  }

  if (!ruleMatched && policy.default !== "allow") {
    reasons.push({ source: "default", name: "default", action: policy.default, detail: `No rule matched, and the default is "${policy.default}".` });
  }

  let action: Action = "allow";
  for (const r of reasons) if (ORDER[r.action] > ORDER[action]) action = r.action;
  return { action, reasons };
}

/** Update what the session knows after a call was allowed to run. */
export function recordCall(policy: Policy, session: Session, call: CallInfo, extraLabels: string[] = [], now = Date.now()): void {
  session.calls++;
  session.callTimes.push(now);
  if (session.callTimes.length > 1000) session.callTimes.splice(0, session.callTimes.length - 1000);
  for (const l of [...labelsFor(policy, namespaced(call.server, call.tool)), ...extraLabels]) session.labels.add(l);
}
