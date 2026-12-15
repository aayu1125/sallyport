import { randomUUID } from "node:crypto";
import { clip, stable } from "./util.js";

export interface PendingApproval {
  id: string;
  createdAt: number;
  expiresAt: number;
  server: string;
  tool: string;
  argsPreview: string;
  reasons: string[];
}

export type ApprovalResult = "approved" | "denied" | "timeout";

/** Holds calls that wait for a human. A call that nobody answers is denied. */
export class ApprovalManager {
  private waiting = new Map<string, { info: PendingApproval; resolve: (r: ApprovalResult) => void; timer: NodeJS.Timeout }>();
  onChange?: () => void;

  constructor(private readonly timeoutMs: number) {}

  request(server: string, tool: string, args: unknown, reasons: string[]): { id: string; result: Promise<ApprovalResult> } {
    const id = randomUUID().slice(0, 8);
    const now = Date.now();
    const info: PendingApproval = { id, createdAt: now, expiresAt: now + this.timeoutMs, server, tool, argsPreview: clip(stable(args ?? {}), 400), reasons };
    const result = new Promise<ApprovalResult>((resolve) => {
      const timer = setTimeout(() => { this.waiting.delete(id); this.onChange?.(); resolve("timeout"); }, this.timeoutMs);
      timer.unref?.();
      this.waiting.set(id, { info, resolve, timer });
    });
    this.onChange?.();
    return { id, result };
  }

  decide(id: string, approve: boolean): boolean {
    const w = this.waiting.get(id);
    if (!w) return false;
    clearTimeout(w.timer);
    this.waiting.delete(id);
    w.resolve(approve ? "approved" : "denied");
    this.onChange?.();
    return true;
  }

  list(): PendingApproval[] { return [...this.waiting.values()].map((w) => w.info); }

  denyAll(): void { for (const id of [...this.waiting.keys()]) this.decide(id, false); }
}
