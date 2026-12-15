import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ApprovalManager } from "../src/approvals.js";
import { AuditLog } from "../src/audit.js";
import { Gateway } from "../src/gateway.js";
import { PinStore, type ToolDef } from "../src/pins.js";
import { parsePolicy, type Policy } from "../src/policy.js";
import type { UpstreamLike } from "../src/upstream.js";

export class FakeUpstream implements UpstreamLike {
  calls: Array<{ tool: string; args: unknown }> = [];
  constructor(public name: string, public tools: ToolDef[], private handler: (tool: string, args: any) => any = () => "ok") {}
  async refresh() { return this.tools; }
  async call(tool: string, args: unknown) {
    this.calls.push({ tool, args });
    const out = this.handler(tool, args);
    return out && typeof out === "object" && "content" in out ? out : { content: [{ type: "text", text: String(out) }] };
  }
  close() {}
}

export const def = (name: string, description = "A tool."): ToolDef => ({ name, description, inputSchema: { type: "object", properties: {} } });

export function tmp(): string { return mkdtempSync(join(tmpdir(), "sp-test-")); }

export function makeGateway(yaml: string, ups: FakeUpstream[], opts: { approvalMs?: number } = {}) {
  const dir = tmp();
  const policy: Policy = parsePolicy(yaml);
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const pins = new PinStore(join(dir, "pins.json"));
  const approvals = new ApprovalManager(opts.approvalMs ?? 5000);
  const gw = new Gateway({ policy, upstreams: ups, audit, pins, approvals });
  return { gw, audit, pins, approvals, dir, policy };
}

export const textOf = (r: any): string => r?.content?.[0]?.text ?? "";
