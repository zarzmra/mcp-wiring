// Controlled local MCP server for tests. Modes: ok | hang | fail-init | fail-tools
import readline from "node:readline";
const mode = process.argv[2] ?? "ok";
if (mode === "hang") {
  setInterval(() => {}, 1000);
} else {
  const rl = readline.createInterface({ input: process.stdin });
  rl.on("line", (line) => {
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      return;
    }
    if (msg.id === undefined || msg.id === null) return; // notification
    const reply = (result) =>
      process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result }) + "\n");
    const fail = (message) =>
      process.stdout.write(
        JSON.stringify({ jsonrpc: "2.0", id: msg.id, error: { code: -32603, message } }) + "\n",
      );
    if (msg.method === "initialize") {
      if (mode === "fail-init") return fail("init boom");
      return reply({
        protocolVersion: msg.params?.protocolVersion ?? "2025-03-26",
        capabilities: { tools: {} },
        serverInfo: { name: "fake-mcp-server", version: "0.0.0" },
      });
    }
    if (msg.method === "tools/list") {
      if (mode === "fail-tools") return fail("tools boom");
      return reply({
        tools: [{ name: "echo", description: "Echo", inputSchema: { type: "object" } }],
      });
    }
    if (msg.method === "ping") return reply({});
    return fail("unknown method");
  });
}
