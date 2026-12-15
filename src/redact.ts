const SECRET_PATTERNS: Array<[string, RegExp]> = [
  ["aws_key", /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g],
  ["openai_key", /\bsk-[A-Za-z0-9_-]{20,}\b/g],
  ["github_token", /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b/g],
  ["private_key", /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)/g],
  ["jwt", /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g],
  ["bearer", /\bBearer\s+[A-Za-z0-9._~+/=-]{20,}/gi],
  ["slack_token", /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g],
];
const EMAIL = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;

export interface RedactResult { text: string; hits: string[] }

export function redactText(text: string, opts: { pii?: boolean } = {}): RedactResult {
  let out = text;
  const hits: string[] = [];
  for (const [name, re] of SECRET_PATTERNS) {
    out = out.replace(re, () => { hits.push(name); return `[REDACTED:${name}]`; });
  }
  if (opts.pii) out = out.replace(EMAIL, () => { hits.push("email"); return "[REDACTED:email]"; });
  return { text: out, hits };
}

/** Names of secret kinds found in text, without changing it. */
export function findSecrets(text: string): string[] {
  const found: string[] = [];
  for (const [name, re] of SECRET_PATTERNS) {
    re.lastIndex = 0;
    if (re.test(text)) found.push(name);
    re.lastIndex = 0;
  }
  return found;
}

/** Redact every string inside a JSON value. */
export function redactDeep(v: unknown, opts: { pii?: boolean } = {}, depth = 0): unknown {
  if (depth > 12) return "[too deep]";
  if (typeof v === "string") return redactText(v, opts).text;
  if (Array.isArray(v)) return v.map((x) => redactDeep(x, opts, depth + 1));
  if (v && typeof v === "object") {
    const o: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v as Record<string, unknown>)) o[k] = redactDeep(x, opts, depth + 1);
    return o;
  }
  return v;
}
