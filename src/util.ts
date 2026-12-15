import { createHash } from "node:crypto";

/** JSON with sorted keys, so the same data always gives the same text (and the same hash). */
export function stable(v: unknown): string {
  if (v === undefined) return "null";
  if (v === null || typeof v !== "object") return JSON.stringify(v) ?? "null";
  if (Array.isArray(v)) return `[${v.map(stable).join(",")}]`;
  const o = v as Record<string, unknown>;
  return `{${Object.keys(o).sort().filter((k) => o[k] !== undefined).map((k) => `${JSON.stringify(k)}:${stable(o[k])}`).join(",")}}`;
}

export const sha256 = (s: string): string => createHash("sha256").update(s).digest("hex");

const cache = new Map<string, RegExp>();
/** Simple glob: `*` matches anything. Everything else is literal. */
export function globToRegExp(glob: string): RegExp {
  let r = cache.get(glob);
  if (!r) {
    r = new RegExp("^" + glob.split("*").map((p) => p.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*") + "$", "s");
    cache.set(glob, r);
  }
  return r;
}
export const globMatch = (glob: string, text: string): boolean => globToRegExp(glob).test(text);

export function clip(s: string, n = 200): string {
  return s.length > n ? s.slice(0, n) + "…" : s;
}
