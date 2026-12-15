import { spawn, type ChildProcess } from "node:child_process";
import { EventEmitter } from "node:events";
import { LineSplitter, type RpcMessage } from "./rpc.js";
import type { ToolDef } from "./pins.js";

export interface UpstreamLike {
  readonly name: string;
  tools: ToolDef[];
  refresh(): Promise<ToolDef[]>;
  call(tool: string, args: unknown, timeoutMs: number): Promise<any>;
  close(): void;
}

export interface UpstreamConfig { command: string; args?: string[]; env?: Record<string, string>; cwd?: string }

export const PROTOCOL_VERSION = "2025-06-18";

/** A real MCP server started as a child process and spoken to over stdio. */
export class StdioUpstream extends EventEmitter implements UpstreamLike {
  tools: ToolDef[] = [];
  private child?: ChildProcess;
  private nextId = 1;
  private pending = new Map<number, { resolve: (v: any) => void; reject: (e: Error) => void; timer: NodeJS.Timeout }>();
  private exited = false;

  constructor(readonly name: string, private readonly cfg: UpstreamConfig) { super(); }

  async start(timeoutMs = 15000): Promise<void> {
    const win = process.platform === "win32";
    // "node" means the same Node that runs Sallyport. This also avoids shell quoting problems on Windows.
    const command = this.cfg.command === "node" ? process.execPath : this.cfg.command;
    const useShell = win && command !== process.execPath;
    const args = (this.cfg.args ?? []).map((a) => (useShell && /\s/.test(a) ? `"${a}"` : a));
    const child = spawn(useShell && /\s/.test(command) ? `"${command}"` : command, args, {
      env: { ...process.env, ...this.cfg.env },
      cwd: this.cfg.cwd,
      stdio: ["pipe", "pipe", "pipe"],
      shell: useShell,
      windowsHide: true,
    });
    this.child = child;
    const split = new LineSplitter();
    child.stdout!.setEncoding("utf8");
    child.stdout!.on("data", (c: string) => split.push(c, (l) => this.onLine(l)));
    child.stderr!.setEncoding("utf8");
    child.stderr!.on("data", (c: string) => { for (const l of c.split("\n")) if (l.trim()) process.stderr.write(`[${this.name}] ${l}\n`); });
    child.on("error", (e) => this.onExit(new Error(`Could not start "${this.cfg.command}": ${e.message}`)));
    child.on("exit", (code) => this.onExit(new Error(`Server "${this.name}" exited (code ${code})`)));
    await this.request("initialize", { protocolVersion: PROTOCOL_VERSION, capabilities: {}, clientInfo: { name: "sallyport", version: "0.1.0" } }, timeoutMs);
    this.notify("notifications/initialized");
    await this.refresh();
  }

  private onExit(err: Error): void {
    if (this.exited) return;
    this.exited = true;
    for (const [, p] of this.pending) { clearTimeout(p.timer); p.reject(err); }
    this.pending.clear();
    this.emit("exit", err);
  }

  private onLine(line: string): void {
    let msg: RpcMessage;
    try { msg = JSON.parse(line) as RpcMessage; } catch { return; }
    if (msg.id !== undefined && msg.id !== null && !msg.method) {
      const p = this.pending.get(Number(msg.id));
      if (!p) return;
      this.pending.delete(Number(msg.id));
      clearTimeout(p.timer);
      if (msg.error) p.reject(new Error(msg.error.message)); else p.resolve(msg.result);
    } else if (msg.method && msg.id !== undefined && msg.id !== null) {
      // The server is asking us for something (sampling, roots). We do not pass these through.
      this.send({ jsonrpc: "2.0", id: msg.id, error: { code: -32601, message: "Not supported through Sallyport" } });
    } else if (msg.method === "notifications/tools/list_changed") {
      this.emit("listChanged");
    }
  }

  private send(msg: RpcMessage): void {
    if (this.exited || !this.child?.stdin?.writable) return;
    this.child.stdin.write(JSON.stringify(msg) + "\n");
  }

  notify(method: string, params?: unknown): void { this.send({ jsonrpc: "2.0", method, params }); }

  request(method: string, params: unknown, timeoutMs = 30000): Promise<any> {
    if (this.exited) return Promise.reject(new Error(`Server "${this.name}" is not running`));
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { this.pending.delete(id); reject(new Error(`"${method}" timed out after ${timeoutMs} ms`)); }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      this.send({ jsonrpc: "2.0", id, method, params });
    });
  }

  async refresh(): Promise<ToolDef[]> {
    const all: ToolDef[] = [];
    let cursor: string | undefined;
    for (let page = 0; page < 20; page++) {
      const res = await this.request("tools/list", cursor ? { cursor } : {}, 15000);
      all.push(...((res?.tools ?? []) as ToolDef[]));
      cursor = res?.nextCursor;
      if (!cursor) break;
    }
    this.tools = all;
    return all;
  }

  call(tool: string, args: unknown, timeoutMs: number): Promise<any> {
    return this.request("tools/call", { name: tool, arguments: args ?? {} }, timeoutMs);
  }

  close(): void {
    this.exited = true;
    for (const [, p] of this.pending) { clearTimeout(p.timer); p.reject(new Error("closing")); }
    this.pending.clear();
    try { this.child?.stdin?.end(); this.child?.kill(); } catch { /* already gone */ }
  }
}
