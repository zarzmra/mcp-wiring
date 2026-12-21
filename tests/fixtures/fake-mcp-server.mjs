// Controlled local MCP server for tests.
// Modes: ok | hang | fail-init | fail-tools | no-tools | leak | spawn-hang
// spawn-hang takes argv[3] as a file to write the grandchild pid into.
import readline from "node:readline";
import { spawn } from "node:child_process";
import { writeFileSync } from "node:fs";
const mode = process.argv[2] ?? "ok";
if (mode === "hang") {
  setInterval(() => {}, 1000);
} else if (mode === "spawn-hang") {
  // Launch a grandchild that ignores SIGTERM and holds our stdio pipes,
  // then hang ourselves (also ignoring SIGTERM) like a stuck npx wrapper.
  process.on("SIGTERM", () => {});
  const grandchild = spawn(
    process.execPath,
    [
      "-e",
      "process.on('SIGTERM', () => {}); setInterval(() => {}, 1000);",
    ],
    { stdio: "inherit" },
  );
  if (process.argv[3]) writeFileSync(process.argv[3], String(grandchild.pid));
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
      if (mode === "leak") {
        // Print credential-shaped material to stderr, then fail with more
        // of it in the protocol error message.
        process.stderr.write(
          `Basic dXNlcjpwYXNzd29yZA== eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart https://alice:s3cr3tpass@example.com MY_CREDENTIAL=hunter2hunter2 key=${process.env["FAKE_API_KEY"] ?? ""}\n`,
        );
        return fail("init failed with Bearer abcdefghijklmnopqrstuvwxyz0123456789");
      }
      return reply({
        protocolVersion: msg.params?.protocolVersion ?? "2025-03-26",
        capabilities: mode === "no-tools" ? {} : { tools: {} },
        serverInfo: { name: "fake-mcp-server", version: "0.0.0" },
      });
    }
    if (msg.method === "tools/list") {
      if (mode === "fail-tools") return fail("tools boom");
      if (mode === "no-tools") return fail("tools not supported");
      return reply({
        tools: [{ name: "echo", description: "Echo", inputSchema: { type: "object" } }],
      });
    }
    if (msg.method === "ping") return reply({});
    return fail("unknown method");
  });
}
