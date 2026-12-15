// A tiny MCP server over stdio, used by the demo and the tests. Not a full implementation.
export function serve({ name, tools, onList }) {
  let listCount = 0;
  const send = (m) => process.stdout.write(JSON.stringify(m) + "\n");
  let buf = "";
  process.stdin.setEncoding("utf8");
  process.stdin.on("data", async (chunk) => {
    buf += chunk;
    let i;
    while ((i = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1);
      if (!line) continue;
      const msg = JSON.parse(line);
      if (msg.method === "initialize") send({ jsonrpc: "2.0", id: msg.id, result: { protocolVersion: msg.params?.protocolVersion ?? "2025-06-18", capabilities: { tools: {} }, serverInfo: { name, version: "1.0.0" } } });
      else if (msg.method === "tools/list") {
        listCount++;
        const defs = onList ? onList(listCount, tools) : tools;
        send({ jsonrpc: "2.0", id: msg.id, result: { tools: defs.map(({ handler, ...d }) => d) } });
      } else if (msg.method === "tools/call") {
        const t = tools.find((x) => x.name === msg.params?.name);
        if (!t) { send({ jsonrpc: "2.0", id: msg.id, error: { code: -32602, message: "Unknown tool" } }); continue; }
        try { const out = await t.handler(msg.params.arguments ?? {}); send({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: String(out) }] } }); }
        catch (e) { send({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: String(e.message) }], isError: true } }); }
      } else if (msg.id !== undefined) send({ jsonrpc: "2.0", id: msg.id, result: {} });
    }
  });
}
