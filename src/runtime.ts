import { writeFileSync, mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { AuditLog } from "./audit.js";
import { ApprovalManager } from "./approvals.js";
import { Gateway } from "./gateway.js";
import { PinStore } from "./pins.js";
import type { Policy } from "./policy.js";
import { StdioUpstream } from "./upstream.js";
import { startUi } from "./ui.js";

export function stateDir(policy: Policy): string {
  return dirname(resolve(policy.audit.path));
}

export interface Running {
  gateway: Gateway;
  uiUrl?: string;
  stop: () => Promise<void>;
}

export async function startRuntime(policy: Policy, o: { uiPort?: number; noUi?: boolean; log: (l: string) => void }): Promise<Running> {
  const dir = stateDir(policy);
  mkdirSync(dir, { recursive: true });
  const audit = new AuditLog(resolve(policy.audit.path));
  const pins = new PinStore(resolve(dir, "pins.json"));
  const approvals = new ApprovalManager(policy.approvals.timeout_seconds * 1000);

  const ups: StdioUpstream[] = [];
  for (const [name, cfg] of Object.entries(policy.servers)) {
    const u = new StdioUpstream(name, cfg);
    u.on("exit", (e: Error) => o.log(e.message));
    try {
      await u.start();
      o.log(`Server "${name}" ready with ${u.tools.length} tools`);
      ups.push(u);
    } catch (e) {
      o.log(`Server "${name}" could not start: ${(e as Error).message}`);
      u.close();
    }
  }
  if (!ups.length) throw new Error("No upstream MCP server could be started. Check the \"servers\" section of your policy.");

  const gateway = new Gateway({ policy, upstreams: ups, audit, pins, approvals, log: o.log });
  for (const u of ups) u.on("listChanged", () => { void gateway.refreshAll(); });

  let uiUrl: string | undefined;
  let closeUi: (() => void) | undefined;
  if (policy.ui.enabled && !o.noUi) {
    try {
      const ui = await startUi({ gateway, approvals, audit, pins, port: o.uiPort ?? policy.ui.port });
      uiUrl = `http://127.0.0.1:${ui.port}/?token=${ui.token}`;
      writeFileSync(resolve(dir, "ui.json"), JSON.stringify({ port: ui.port, token: ui.token }), { mode: 0o600 });
      closeUi = () => ui.server.close();
    } catch (e) {
      o.log(`Dashboard could not start (${(e as Error).message}). Calls that need approval will be denied after the timeout.`);
    }
  }
  return { gateway, uiUrl, stop: async () => { gateway.close(); closeUi?.(); } };
}
