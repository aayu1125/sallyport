import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { verifyAudit } from "./audit.js";
import type { Gateway } from "./gateway.js";
import type { PinStore } from "./pins.js";
import type { ApprovalManager } from "./approvals.js";
import type { AuditLog } from "./audit.js";

export interface UiOptions { gateway: Gateway; approvals: ApprovalManager; audit: AuditLog; pins: PinStore; port: number; token?: string }

const here = dirname(fileURLToPath(import.meta.url));

function same(a: string, b: string): boolean {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

/** A small local control panel. It only listens on 127.0.0.1 and needs a secret token. */
export function startUi(o: UiOptions): Promise<{ server: Server; port: number; token: string }> {
  const token = o.token ?? randomBytes(24).toString("hex");
  const html = readFileSync(join(here, "ui", "index.html"), "utf8");

  const send = (res: ServerResponse, status: number, body: unknown, type = "application/json") => {
    res.writeHead(status, {
      "content-type": `${type}; charset=utf-8`, "cache-control": "no-store", "x-content-type-options": "nosniff",
      "content-security-policy": "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
      "referrer-policy": "no-referrer",
    });
    res.end(typeof body === "string" ? body : JSON.stringify(body));
  };
  const readBody = (req: IncomingMessage): Promise<any> => new Promise((resolve, reject) => {
    let n = 0; const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => { n += c.length; if (n > 64 * 1024) { reject(new Error("Body too large")); req.destroy(); } else chunks.push(c); });
    req.on("end", () => { try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : {}); } catch { reject(new Error("Invalid JSON")); } });
  });

  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? "/", "http://localhost");
      const port = (server.address() as { port: number }).port;
      const host = (req.headers.host ?? "").toLowerCase();
      if (host !== `127.0.0.1:${port}` && host !== `localhost:${port}`) return send(res, 403, { error: "Bad host" });

      const cookie = /(?:^|; )sp_token=([a-f0-9]+)/.exec(req.headers.cookie ?? "")?.[1] ?? "";
      const bearer = /^Bearer (.+)$/.exec(String(req.headers.authorization ?? ""))?.[1] ?? "";
      const qs = url.searchParams.get("token") ?? "";
      const authed = same(cookie, token) || same(bearer, token);

      if (url.pathname === "/" && req.method === "GET") {
        if (!authed && same(qs, token)) {
          res.writeHead(302, { location: "/", "set-cookie": `sp_token=${token}; HttpOnly; SameSite=Strict; Path=/`, "cache-control": "no-store" });
          return res.end();
        }
        if (!authed) return send(res, 401, "<p>Open the link printed by Sallyport when it started (it contains the token).</p>", "text/html");
        return send(res, 200, html, "text/html");
      }
      if (!authed) return send(res, 401, { error: "Unauthorized" });

      if (url.pathname === "/api/state" && req.method === "GET") {
        const g = o.gateway;
        return send(res, 200, {
          session: { id: g.session.id, labels: [...g.session.labels], calls: g.session.calls },
          policy: { default: g.policy.default, rules: g.policy.rules.length, flow: g.policy.flow, pinMode: g.policy.pins.mode },
          tools: g.tools(),
          pending: o.approvals.list(),
          recent: o.audit.recent.slice(-150).reverse(),
          chain: verifyAudit(o.audit.path),
        });
      }
      // Anything below changes state: require the custom header so other web pages cannot trigger it.
      if (req.method === "POST" && req.headers["x-sallyport"] !== "1") return send(res, 403, { error: "Missing header" });

      const am = /^\/api\/approvals\/([a-f0-9-]+)$/.exec(url.pathname);
      if (am && req.method === "POST") {
        const body = await readBody(req);
        return send(res, 200, { ok: o.approvals.decide(am[1]!, body.approve === true) });
      }
      if (url.pathname === "/api/pins/accept" && req.method === "POST") {
        const body = await readBody(req);
        const okk = typeof body.tool === "string" && o.pins.accept(body.tool);
        if (okk) o.gateway.rescan();
        return send(res, okk ? 200 : 404, { ok: okk });
      }
      return send(res, 404, { error: "Not found" });
    } catch (e) {
      return send(res, 400, { error: (e as Error).message });
    }
  });

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(o.port, "127.0.0.1", () => resolve({ server, port: (server.address() as { port: number }).port, token }));
  });
}
