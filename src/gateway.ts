import { AuditLog, type AuditEntry } from "./audit.js";
import { ApprovalManager } from "./approvals.js";
import { PinStore, type ToolDef } from "./pins.js";
import { evaluate, labelsFor, namespaced, recordCall, Session, type Decision, type Policy } from "./policy.js";
import { redactDeep, redactText } from "./redact.js";
import { ERR, fail, ok, type RpcMessage } from "./rpc.js";
import { scanText, scanToolDefinition, worst, type Finding } from "./scan.js";
import type { UpstreamLike } from "./upstream.js";
import { PROTOCOL_VERSION } from "./upstream.js";
import { clip, sha256, stable } from "./util.js";

export const VERSION = "0.1.0";
const SEP = "__";

export interface GatewayOptions {
  policy: Policy;
  upstreams: UpstreamLike[];
  audit: AuditLog;
  pins: PinStore;
  approvals: ApprovalManager;
  sessionId?: string;
  callTimeoutMs?: number;
  log?: (line: string) => void;
}

export interface ToolStatus {
  name: string;
  server: string;
  labels: string[];
  state: "ok" | "new" | "unreviewed" | "drift" | "flagged";
  visible: boolean;
  findings: Finding[];
  description: string;
  pending?: { description: string };
}

const text = (t: string, isError = false) => ({ content: [{ type: "text", text: t }], isError });

export class Gateway {
  readonly session: Session;
  private readonly byServer = new Map<string, UpstreamLike>();
  private status = new Map<string, ToolStatus>();
  private readonly log: (l: string) => void;

  constructor(private readonly o: GatewayOptions) {
    this.session = new Session(o.sessionId ?? `s-${Date.now().toString(36)}`);
    for (const u of o.upstreams) this.byServer.set(u.name, u);
    this.log = o.log ?? (() => {});
    this.rescan();
  }

  get policy(): Policy { return this.o.policy; }

  /** Compare every tool with its pin and scan its text. */
  rescan(): void {
    this.o.pins.load();
    const next = new Map<string, ToolStatus>();
    for (const [server, up] of this.byServer) {
      for (const def of up.tools) {
        const full = namespaced(server, def.name);
        const chk = this.o.pins.check(full, def, this.o.policy.pins.mode);
        const findings = scanToolDefinition(def);
        const flagged = this.o.policy.pins.quarantine_on_scan && worst(findings) === "high";
        const hidden = chk.state === "drift" || chk.state === "unreviewed" || flagged;
        next.set(full, {
          name: full, server, labels: labelsFor(this.o.policy, full),
          state: chk.state === "ok" || chk.state === "new" ? (flagged ? "flagged" : chk.state) : chk.state,
          visible: !hidden, findings, description: chk.record.description,
          pending: chk.record.pending ? { description: chk.record.pending.description } : undefined,
        });
        if (hidden && (this.status.get(full)?.visible ?? true)) {
          this.log(`Tool ${full} hidden: ${chk.state === "drift" ? "its definition changed" : chk.state === "unreviewed" ? "not reviewed yet" : "suspicious text in its description"}`);
        }
      }
    }
    this.status = next;
  }

  tools(): ToolStatus[] { return [...this.status.values()]; }

  async refreshAll(): Promise<void> {
    await Promise.all([...this.byServer.values()].map((u) => u.refresh().catch((e: Error) => this.log(`Could not list tools of ${u.name}: ${e.message}`))));
    this.rescan();
  }

  /** Handle one message from the agent. Returns null for notifications. */
  async handle(msg: RpcMessage): Promise<RpcMessage | null> {
    const id = msg.id;
    if (!msg.method) return id !== undefined ? fail(id, ERR.invalidRequest, "Invalid request") : null;
    const isNotification = id === undefined || id === null;
    try {
      switch (msg.method) {
        case "initialize":
          return ok(id, {
            protocolVersion: typeof msg.params?.protocolVersion === "string" ? msg.params.protocolVersion : PROTOCOL_VERSION,
            capabilities: { tools: { listChanged: false } },
            serverInfo: { name: "sallyport", version: VERSION },
            instructions: "Tools are checked by Sallyport before they run. A blocked call returns an explanation.",
          });
        case "ping": return ok(id, {});
        case "tools/list": {
          await this.refreshAll();
          const tools = [...this.byServer].flatMap(([server, up]) =>
            up.tools.filter((d) => this.status.get(namespaced(server, d.name))?.visible).map((d) => ({ ...d, name: namespaced(server, d.name) })));
          return ok(id, { tools });
        }
        case "tools/call": return ok(id, await this.callTool(String(msg.params?.name ?? ""), msg.params?.arguments ?? {}));
        case "resources/list": return ok(id, { resources: [] });
        case "prompts/list": return ok(id, { prompts: [] });
        default:
          if (isNotification) return null;
          return fail(id, ERR.methodNotFound, `Sallyport does not support "${msg.method}" yet`);
      }
    } catch (e) {
      if (isNotification) return null;
      return fail(id, ERR.internal, (e as Error).message);
    }
  }

  private split(full: string): { server: string; tool: string } | null {
    const i = full.indexOf(SEP);
    if (i <= 0) return null;
    return { server: full.slice(0, i), tool: full.slice(i + SEP.length) };
  }

  async callTool(full: string, args: unknown): Promise<unknown> {
    const t0 = Date.now();
    const parts = this.split(full);
    const up = parts ? this.byServer.get(parts.server) : undefined;
    if (!parts || !up || !up.tools.some((d) => d.name === parts.tool)) return text(`Sallyport: unknown tool "${full}".`, true);
    const { server, tool } = parts;
    const policy = this.o.policy;
    const call = { server, tool, args };

    this.rescan();
    const st = this.status.get(full)!;
    const decision: Decision = evaluate(policy, this.session, call);
    if (!st.visible) {
      const why = st.state === "drift" ? "its definition changed since you approved it (possible rug pull)" : st.state === "unreviewed" ? "it has not been reviewed yet (strict pin mode)" : "its description contains suspicious instructions";
      decision.reasons.unshift({ source: "quarantine", name: "quarantine", action: "deny", detail: `This tool is blocked because ${why}. Review it, then run: sallyport pins accept ${full}` });
      decision.action = "deny";
    }

    let outcome: AuditEntry["outcome"] = "denied";
    let approvedBy: AuditEntry["approvedBy"];
    let run = decision.action === "allow";

    if (decision.action === "approve") {
      const { result } = this.o.approvals.request(server, tool, args, decision.reasons.filter((r) => r.action === "approve").map((r) => r.detail));
      const r = await result;
      if (r === "approved") { run = true; approvedBy = "human"; outcome = "approved"; } else { outcome = r === "timeout" ? "timeout" : "denied"; if (r === "timeout") approvedBy = "timeout"; }
    }

    if (!run) {
      const blocking = decision.reasons.filter((r) => r.action !== "allow");
      const msg = decision.action === "approve"
        ? `Sallyport: a person did not approve this call${outcome === "timeout" ? " in time" : ""}.\n${blocking.map((r) => `- ${r.detail}`).join("\n")}`
        : `Sallyport blocked this call.\n${blocking.map((r) => `- ${r.detail}`).join("\n")}`;
      this.record(call, decision, outcome, Date.now() - t0, { approvedBy });
      return text(msg, true);
    }

    let raw: any;
    try {
      raw = await up.call(tool, args, this.o.callTimeoutMs ?? 30_000);
    } catch (e) {
      recordCall(policy, this.session, call);
      this.record(call, decision, "error", Date.now() - t0, { approvedBy });
      return text(`Sallyport: the server "${server}" failed: ${(e as Error).message}`, true);
    }

    // Look at what came back before the agent sees it.
    const extra: string[] = [];
    const findings: string[] = [];
    const redactions: string[] = [];
    let result = raw;
    const resultText = flattenText(raw);
    if (policy.results.injection !== "off") {
      const f = scanText(resultText).filter((x) => x.severity !== "low");
      if (f.length) {
        findings.push(...f.map((x) => `${x.id}: ${x.message}`));
        extra.push("untrusted");
        if (policy.results.injection === "deny" && worst(f) === "high") {
          recordCall(policy, this.session, call, extra);
          this.record(call, decision, "denied", Date.now() - t0, { approvedBy, findings, resultBytes: resultText.length });
          return text(`Sallyport withheld this result because it contains instructions aimed at the model (${f.map((x) => x.id).join(", ")}).`, true);
        }
      }
    }
    if (policy.secrets.redact_results) {
      result = redactDeep(raw, { pii: policy.secrets.redact_pii });
      const r = redactText(resultText, { pii: policy.secrets.redact_pii });
      redactions.push(...r.hits);
    }
    const bytes = Buffer.byteLength(stable(result));
    if (bytes > policy.limits.max_result_bytes) {
      recordCall(policy, this.session, call, extra);
      this.record(call, decision, "ok", Date.now() - t0, { approvedBy, findings, redactions, resultBytes: bytes });
      return text(`Sallyport: the result is too large (${bytes} bytes, limit ${policy.limits.max_result_bytes}).`, true);
    }
    recordCall(policy, this.session, call, extra);
    this.record(call, decision, raw?.isError ? "error" : "ok", Date.now() - t0, { approvedBy, findings, redactions, resultBytes: bytes });
    return result;
  }

  private record(call: { server: string; tool: string; args: unknown }, d: Decision, outcome: AuditEntry["outcome"], ms: number, extra: { approvedBy?: AuditEntry["approvedBy"]; findings?: string[]; redactions?: string[]; resultBytes?: number }): void {
    const mode = this.o.policy.audit.args;
    const safeArgs = redactDeep(call.args ?? {});
    this.o.audit.append({
      ts: new Date().toISOString(), session: this.session.id, server: call.server, tool: call.tool,
      args: mode === "redacted" ? safeArgs : undefined,
      argsHash: sha256(stable(call.args ?? {})),
      decision: d.action, outcome, approvedBy: extra.approvedBy,
      reasons: d.reasons.filter((r) => r.action !== "allow" || r.source === "rule").map((r) => ({ source: r.source, name: r.name, detail: clip(r.detail, 300) })),
      durationMs: ms, resultBytes: extra.resultBytes,
      redactions: extra.redactions?.length ? [...new Set(extra.redactions)] : undefined,
      findings: extra.findings?.length ? extra.findings : undefined,
      labelsAfter: [...this.session.labels].sort(),
    });
  }

  close(): void {
    this.o.approvals.denyAll();
    for (const u of this.byServer.values()) u.close();
  }
}

export function flattenText(result: any): string {
  if (!result) return "";
  const parts: string[] = [];
  for (const c of Array.isArray(result.content) ? result.content : []) {
    if (c?.type === "text" && typeof c.text === "string") parts.push(c.text);
    else if (c?.type === "resource" && typeof c.resource?.text === "string") parts.push(c.resource.text);
  }
  if (result.structuredContent) parts.push(stable(result.structuredContent));
  return parts.join("\n");
}

export type { ToolDef };
