export interface RpcMessage {
  jsonrpc: "2.0";
  id?: string | number | null;
  method?: string;
  params?: any;
  result?: any;
  error?: { code: number; message: string; data?: unknown };
}

export const ERR = { parse: -32700, invalidRequest: -32600, methodNotFound: -32601, invalidParams: -32602, internal: -32603 } as const;

export const ok = (id: RpcMessage["id"], result: unknown): RpcMessage => ({ jsonrpc: "2.0", id: id ?? null, result });
export const fail = (id: RpcMessage["id"], code: number, message: string): RpcMessage => ({ jsonrpc: "2.0", id: id ?? null, error: { code, message } });

/** Splits a byte stream into JSON lines (the MCP stdio framing). */
export class LineSplitter {
  private buf = "";
  push(chunk: string, onLine: (line: string) => void): void {
    this.buf += chunk;
    let i: number;
    while ((i = this.buf.indexOf("\n")) >= 0) {
      const line = this.buf.slice(0, i).trim();
      this.buf = this.buf.slice(i + 1);
      if (line) onLine(line);
    }
    if (this.buf.length > 16 * 1024 * 1024) this.buf = "";
  }
}
