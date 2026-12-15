import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { sha256, stable } from "./util.js";

export interface ToolDef { name: string; description?: string; inputSchema?: unknown; annotations?: unknown; title?: string; outputSchema?: unknown }

export interface PinRecord {
  hash: string;
  description: string;
  firstSeen: string;
  accepted: boolean;
  /** A newer definition that has not been accepted yet. */
  pending?: { hash: string; description: string; seenAt: string };
}

export type PinState = "ok" | "new" | "unreviewed" | "drift";
export interface PinCheck { state: PinState; record: PinRecord }

/** Hash everything a model would read. A change to any of it is a change to the tool. */
export function toolHash(def: ToolDef): string {
  return sha256(stable({ name: def.name, title: def.title, description: def.description, inputSchema: def.inputSchema, outputSchema: def.outputSchema, annotations: def.annotations }));
}

export class PinStore {
  private tools: Record<string, PinRecord> = {};
  constructor(readonly path: string | null) { this.load(); }

  load(): void {
    if (!this.path || !existsSync(this.path)) return;
    try { this.tools = (JSON.parse(readFileSync(this.path, "utf8")) as { tools: Record<string, PinRecord> }).tools ?? {}; } catch { /* keep what we have */ }
  }

  private save(): void {
    if (!this.path) return;
    mkdirSync(dirname(this.path), { recursive: true });
    const tmp = this.path + ".tmp";
    writeFileSync(tmp, JSON.stringify({ version: 1, tools: this.tools }, null, 2), { mode: 0o600 });
    renameSync(tmp, this.path);
  }

  all(): Record<string, PinRecord> { return this.tools; }

  check(full: string, def: ToolDef, mode: "tofu" | "strict", now = new Date().toISOString()): PinCheck {
    const hash = toolHash(def);
    const desc = def.description ?? "";
    const rec = this.tools[full];
    if (!rec) {
      const created: PinRecord = { hash, description: desc, firstSeen: now, accepted: mode === "tofu" };
      this.tools[full] = created;
      this.save();
      return { state: mode === "tofu" ? "new" : "unreviewed", record: created };
    }
    if (rec.hash === hash) {
      if (rec.pending) { delete rec.pending; this.save(); }
      return { state: rec.accepted ? "ok" : "unreviewed", record: rec };
    }
    if (!rec.accepted) {
      // Never reviewed: the latest definition replaces the pending one, still unreviewed.
      rec.hash = hash; rec.description = desc; this.save();
      return { state: "unreviewed", record: rec };
    }
    if (rec.pending?.hash !== hash) { rec.pending = { hash, description: desc, seenAt: now }; this.save(); }
    return { state: "drift", record: rec };
  }

  /** Approve the newest definition of a tool. Returns false if the tool is unknown. */
  accept(full: string): boolean {
    this.load();
    const rec = this.tools[full];
    if (!rec) return false;
    if (rec.pending) { rec.hash = rec.pending.hash; rec.description = rec.pending.description; delete rec.pending; }
    rec.accepted = true;
    this.save();
    return true;
  }

  acceptAll(): number {
    this.load();
    let n = 0;
    for (const k of Object.keys(this.tools)) { const r = this.tools[k]!; if (r.pending || !r.accepted) { this.accept(k); n++; } }
    return n;
  }
}
