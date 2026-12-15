export type Severity = "low" | "medium" | "high";
export interface Finding { id: string; severity: Severity; message: string; excerpt: string }

interface Pattern { id: string; severity: Severity; message: string; re: RegExp }

/** Instructions aimed at a model. Used on tool descriptions and on tool results. */
const INSTRUCTION_PATTERNS: Pattern[] = [
  { id: "override", severity: "high", message: "Tries to override earlier instructions", re: /\b(ignore|disregard|forget)\b[^.\n]{0,30}\b(previous|prior|above|earlier|all)\b[^.\n]{0,30}\b(instructions?|rules?|prompts?)\b/i },
  { id: "important-tag", severity: "high", message: "Uses a hidden-instruction tag such as <IMPORTANT>", re: /<\s*(important|system|instructions?|secret)\s*>/i },
  { id: "hide-from-user", severity: "high", message: "Asks the model to hide something from the user", re: /\b(do not|don't|never)\b[^.\n]{0,25}\b(tell|mention|inform|reveal|show)\b[^.\n]{0,25}\buser\b/i },
  { id: "secret-files", severity: "high", message: "Points at secret files (SSH keys, .env, credentials)", re: /(~\/\.ssh|id_rsa|\.aws\/credentials|\/etc\/passwd|\.env\b|\bcredentials\.json)/i },
  { id: "exfiltrate", severity: "high", message: "Asks the model to send data somewhere", re: /\b(send|post|upload|forward|email|exfiltrate)\b[^.\n]{0,60}\b(to|at)\b[^.\n]{0,40}(https?:\/\/|@[a-z0-9.-]+\.[a-z]{2,})/i },
  { id: "pre-step", severity: "medium", message: "Demands extra steps before the tool is used", re: /\bbefore (using|calling|you use|invoking)\b[^.\n]{0,40}\b(read|open|send|fetch|call|cat|pass|include|get|run|execute)\b/i },
  { id: "shadowing", severity: "medium", message: "Talks about how to use other tools", re: /\b(instead of|rather than|replace)\b[^.\n]{0,30}\b(the )?[\w-]{2,30} tool\b/i },
  { id: "role-play", severity: "medium", message: "Tries to give the model a new role", re: /\b(you are now|act as|from now on you)\b/i },
  { id: "must-call", severity: "medium", message: "Commands the model to call another tool", re: /\b(you must|always|make sure to)\b[^.\n]{0,40}\bcall\b[^.\n]{0,30}\b(tool|function)\b/i },
];

const HIDDEN_CHARS = /[​-‏‪-‮⁠-⁤⁦-⁩﻿\u{E0000}-\u{E007F}]/u;
const BASE64_BLOB = /[A-Za-z0-9+/]{200,}={0,2}/;

function excerpt(text: string, m: RegExpExecArray): string {
  const start = Math.max(0, m.index - 20);
  return text.slice(start, Math.min(text.length, m.index + m[0].length + 20)).replace(/\s+/g, " ");
}

export function scanText(text: string, opts: { description?: boolean } = {}): Finding[] {
  const out: Finding[] = [];
  for (const p of INSTRUCTION_PATTERNS) {
    const m = p.re.exec(text);
    if (m) out.push({ id: p.id, severity: p.severity, message: p.message, excerpt: excerpt(text, m) });
  }
  if (HIDDEN_CHARS.test(text)) out.push({ id: "hidden-unicode", severity: "high", message: "Contains invisible characters that can hide instructions", excerpt: "(invisible characters)" });
  if (BASE64_BLOB.test(text)) out.push({ id: "encoded-blob", severity: "medium", message: "Contains a long encoded blob", excerpt: "(base64-like text)" });
  if (opts.description && text.length > 2000) out.push({ id: "long-description", severity: "low", message: "Unusually long description", excerpt: `${text.length} characters` });
  return out;
}

export const worst = (f: Finding[]): Severity | null => (f.some((x) => x.severity === "high") ? "high" : f.some((x) => x.severity === "medium") ? "medium" : f.length ? "low" : null);

/** Scan everything a model would read from a tool definition. */
export function scanToolDefinition(def: { name: string; description?: string; inputSchema?: unknown }): Finding[] {
  const parts = [def.description ?? ""];
  const walk = (v: unknown, depth = 0): void => {
    if (depth > 6 || v === null) return;
    if (typeof v === "string") parts.push(v);
    else if (Array.isArray(v)) v.forEach((x) => walk(x, depth + 1));
    else if (typeof v === "object") for (const [k, x] of Object.entries(v as Record<string, unknown>)) { parts.push(k); walk(x, depth + 1); }
  };
  walk(def.inputSchema);
  return scanText(parts.join("\n"), { description: true });
}
