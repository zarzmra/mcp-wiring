// Minimal local MCP server used by examples/valid-config.json.
// No network, no dependencies: run from the repository root with
//   node dist/cli.js check --config examples/valid-config.json
import readline from "node:readline";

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
  if (msg.method === "initialize") {
    reply({
      protocolVersion: msg.params?.protocolVersion ?? "2025-03-26",
      capabilities: { tools: {} },
      serverInfo: { name: "local-example", version: "0.0.0" },
    });
  } else if (msg.method === "tools/list") {
    reply({
      tools: [{ name: "echo", description: "Echo", inputSchema: { type: "object" } }],
    });
  } else if (msg.method === "ping") {
    reply({});
  } else {
    process.stdout.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: msg.id,
        error: { code: -32601, message: "unknown method" },
      }) + "\n",
    );
  }
});
