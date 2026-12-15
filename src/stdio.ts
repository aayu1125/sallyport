import type { Gateway } from "./gateway.js";
import { ERR, fail, LineSplitter, type RpcMessage } from "./rpc.js";

/** Serve the gateway to an agent over this process's stdin/stdout. Nothing else may write to stdout. */
export function serveStdio(gw: Gateway, input = process.stdin, output = process.stdout): Promise<void> {
  return new Promise((resolve) => {
    const split = new LineSplitter();
    let inflight = 0;
    let ended = false;
    const maybeDone = () => { if (ended && inflight === 0) resolve(); };
    const write = (m: RpcMessage) => output.write(JSON.stringify(m) + "\n");

    input.setEncoding("utf8");
    input.on("data", (chunk: string) => split.push(chunk, (line) => {
      let msg: RpcMessage;
      try { msg = JSON.parse(line) as RpcMessage; } catch { write(fail(null, ERR.parse, "Invalid JSON")); return; }
      inflight++;
      gw.handle(msg).then((res) => { if (res) write(res); }).catch((e: Error) => { if (msg.id !== undefined && msg.id !== null) write(fail(msg.id, ERR.internal, e.message)); })
        .finally(() => { inflight--; maybeDone(); });
    }));
    input.on("end", () => { ended = true; maybeDone(); });
    input.on("close", () => { ended = true; maybeDone(); });
  });
}
