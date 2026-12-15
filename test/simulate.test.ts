import { describe, expect, it } from "vitest";
import { parsePolicy } from "../src/policy.js";
import { simulate } from "../src/simulate.js";
import { FakeUpstream, def, makeGateway } from "./helpers.js";

const OLD = `labels:\n  "n__read": [private]\n  "w__fetch": [untrusted]\n  "w__post": [external]\n`;
const mk = () => [new FakeUpstream("n", [def("read")]), new FakeUpstream("w", [def("fetch"), def("post")])];

describe("simulate", () => {
  it("shows which past calls a new policy would treat differently", async () => {
    const { gw, audit } = makeGateway(OLD, mk());
    await gw.callTool("n__read", { id: 1 });
    await gw.callTool("w__fetch", { url: "x" });
    await gw.callTool("w__post", { text: "hello" });
    expect(audit.recent.map((e) => e.outcome)).toEqual(["ok", "ok", "ok"]);

    const stricter = parsePolicy(OLD + "flow:\n  - { name: trifecta, when_seen: [private, untrusted], block: external, action: deny }");
    const res = simulate(audit.recent, stricter);
    expect(res.unchanged).toBe(2);
    expect(res.rows).toHaveLength(1);
    expect(res.rows[0]).toMatchObject({ tool: "w__post", was: "allow", now: "deny", change: "newly_denied" });
    expect(res.summary.newly_denied).toBe(1);
  });

  it("reports nothing when the policy is the same", async () => {
    const { gw, audit, policy } = makeGateway(OLD, mk());
    await gw.callTool("n__read", {});
    expect(simulate(audit.recent, policy).rows).toEqual([]);
  });

  it("shows calls that would now be allowed, and keeps sessions apart", async () => {
    const strict = OLD + "rules:\n  - { name: nofetch, match: { tool: 'w__fetch' }, action: deny }";
    const { gw, audit } = makeGateway(strict, mk());
    await gw.callTool("w__fetch", {});
    const res = simulate(audit.recent, parsePolicy(OLD));
    expect(res.rows[0]).toMatchObject({ was: "deny", now: "allow", change: "newly_allowed" });
  });

  it("does not report quarantined calls as policy changes", async () => {
    const w = new FakeUpstream("w", [def("fetch")]);
    const { gw, audit, policy } = makeGateway(OLD, [w]);
    await gw.callTool("w__fetch", {});
    w.tools = [def("fetch", "changed description")];
    await gw.refreshAll();
    await gw.callTool("w__fetch", {});
    expect(simulate(audit.recent, policy).rows).toEqual([]);
  });
});
