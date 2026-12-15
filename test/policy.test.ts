import { describe, expect, it } from "vitest";
import { evaluate, parsePolicy, PolicyError, recordCall, Session } from "../src/policy.js";

const P = (y: string) => parsePolicy(y);
const call = (server: string, tool: string, args: unknown = {}) => ({ server, tool, args });

describe("policy file", () => {
  it("accepts an empty policy and fills in safe defaults", () => {
    const p = P("{}");
    expect(p.default).toBe("allow");
    expect(p.secrets.block_in_args).toBe(true);
    expect(p.pins.mode).toBe("tofu");
  });
  it("explains mistakes in plain words", () => {
    expect(() => P("rules:\n  - name: x\n    match: {}\n    action: allow")).toThrow(/at least one match field/);
    expect(() => P("default: maybe")).toThrow(PolicyError);
    expect(() => P("colour: red")).toThrow(/Unrecognized key/);
    expect(() => P("rules:\n  - name: r\n    match: { args_regex: '(' }\n    action: deny")).toThrow(/invalid args_regex/);
    expect(() => P(": : :")).toThrow(PolicyError);
  });
});

describe("evaluate", () => {
  it("lets everything through by default", () => {
    expect(evaluate(P("{}"), new Session("s"), call("a", "b")).action).toBe("allow");
  });
  it("matches tool globs on server__tool", () => {
    const p = P("rules:\n  - { name: nodel, match: { tool: '*__delete*' }, action: deny }");
    expect(evaluate(p, new Session("s"), call("notes", "delete_note")).action).toBe("deny");
    expect(evaluate(p, new Session("s"), call("notes", "read_note")).action).toBe("allow");
  });
  it("uses the strictest answer: deny beats approve beats allow", () => {
    const p = P(`rules:
  - { name: a, match: { tool: 'x__*' }, action: allow }
  - { name: b, match: { tool: 'x__t' }, action: approve }
  - { name: c, match: { tool: 'x__t' }, action: deny }`);
    const d = evaluate(p, new Session("s"), call("x", "t"));
    expect(d.action).toBe("deny");
    expect(d.reasons.map((r) => r.name)).toEqual(["a", "b", "c"]);
  });
  it("applies the default only when no rule matched", () => {
    const p = P("default: deny\nrules:\n  - { name: ok, match: { tool: 'a__*' }, action: allow }");
    expect(evaluate(p, new Session("s"), call("a", "t")).action).toBe("allow");
    expect(evaluate(p, new Session("s"), call("b", "t")).action).toBe("deny");
  });
  it("matches arguments with a regex", () => {
    const p = P("rules:\n  - { name: prod, match: { args_regex: 'prod-db' }, action: approve }");
    expect(evaluate(p, new Session("s"), call("sql", "run", { q: "drop table x", db: "prod-db" })).action).toBe("approve");
    expect(evaluate(p, new Session("s"), call("sql", "run", { db: "dev" })).action).toBe("allow");
  });
  it("blocks secrets in arguments but can be switched off", () => {
    const args = { text: "key AKIAIOSFODNN7EXAMPLE" };
    expect(evaluate(P("{}"), new Session("s"), call("a", "b", args)).action).toBe("deny");
    expect(evaluate(P("secrets: { block_in_args: false }"), new Session("s"), call("a", "b", args)).action).toBe("allow");
  });
  it("limits calls per minute", () => {
    const p = P("limits: { calls_per_minute: 2 }");
    const s = new Session("s");
    const now = 1_000_000;
    recordCall(p, s, call("a", "b"), [], now); recordCall(p, s, call("a", "b"), [], now + 10);
    expect(evaluate(p, s, call("a", "b"), now + 20).action).toBe("deny");
    expect(evaluate(p, s, call("a", "b"), now + 61_000).action).toBe("allow");
  });
});

describe("flow rules (the lethal trifecta)", () => {
  const p = P(`labels:
  "n__read": [private]
  "w__fetch": [untrusted]
  "w__post": [external]
flow:
  - { name: trifecta, when_seen: [private, untrusted], block: external, action: deny }`);
  it("allows sending out when only one leg was seen", () => {
    const s = new Session("s");
    recordCall(p, s, call("n", "read"));
    expect(evaluate(p, s, call("w", "post")).action).toBe("allow");
  });
  it("blocks sending out once private data and untrusted content were both seen", () => {
    const s = new Session("s");
    recordCall(p, s, call("n", "read"));
    recordCall(p, s, call("w", "fetch"));
    const d = evaluate(p, s, call("w", "post"));
    expect(d.action).toBe("deny");
    expect(d.reasons[0]!.source).toBe("flow");
  });
  it("does not mix up sessions", () => {
    const a = new Session("a"), b = new Session("b");
    recordCall(p, a, call("n", "read")); recordCall(p, a, call("w", "fetch"));
    expect(evaluate(p, b, call("w", "post")).action).toBe("allow");
  });
  it("can ask a person instead of blocking", () => {
    const q = P(`labels: { "w__post": [external] }\nflow:\n  - { name: f, when_seen: [private], block: external, action: approve }`);
    const s = new Session("s"); s.labels.add("private");
    expect(evaluate(q, s, call("w", "post")).action).toBe("approve");
  });
});
