import { mkdtemp, writeFile, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  checkConfig,
  envRefs,
  exitCodeFor,
  explain,
  expandEnv,
  formatTerminal,
  isPrivateHost,
  parseConfigText,
  redact,
  resolveExecutable,
} from "../src/index.js";
import { createProgram } from "../src/cli.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const fake = path.join(here, "fixtures", "fake-mcp-server.mjs");
const node = process.execPath;

async function tmpConfig(
  content: string,
  name = ".mcp.json",
): Promise<{ dir: string; file: string }> {
  const dir = await mkdtemp(path.join(tmpdir(), "mcp-doctor-"));
  const file = path.join(dir, name);
  await writeFile(file, content);
  return { dir, file };
}
const stdioConfig = (mode: string, extra = "") =>
  JSON.stringify({ mcpServers: { fake: { command: node, args: [fake, mode] } } }) + extra;

describe("parseConfigText", () => {
  it("parses mcpServers format", () => {
    const p = parseConfigText(stdioConfig("ok"));
    expect(p.format).toBe("mcpServers");
    expect(p.servers[0]?.command).toBe(node);
    expect(p.findings).toEqual([]);
  });
  it("parses VS Code servers format", () => {
    const p = parseConfigText(
      JSON.stringify({
        servers: {
          a: { type: "stdio", command: "node", args: [] },
          b: { type: "http", url: "https://example.com/mcp" },
        },
      }),
    );
    expect(p.format).toBe("servers");
    expect(p.servers.map((s) => s.transport)).toEqual(["stdio", "http"]);
  });
  it("parses OpenCode v2 mcp.servers and v1 mcp.<name>", () => {
    const v2 = parseConfigText(
      JSON.stringify({
        mcp: {
          servers: { a: { type: "local", command: ["node", "s.js"], environment: { X: "1" } } },
        },
      }),
    );
    expect(v2.servers[0]).toMatchObject({ command: "node", args: ["s.js"], env: { X: "1" } });
    const v1 = parseConfigText(
      JSON.stringify({ mcp: { a: { type: "remote", url: "https://example.com/mcp" } } }),
    );
    expect(v1.servers[0]?.transport).toBe("http");
  });
  it("reports invalid JSON with line/column (MCP002)", () => {
    const p = parseConfigText('{\n  "mcpServers": {\n}');
    expect(p.findings[0]?.code).toBe("MCP002");
    expect(p.findings[0]?.message).toMatch(/line \d+, column \d+/);
  });
  it("reports unsupported format (MCP012) and bad structure (MCP003)", () => {
    expect(parseConfigText('{"foo":{}}').findings[0]?.code).toBe("MCP012");
    expect(parseConfigText('{"mcpServers":{"a":42}}').findings[0]?.code).toBe("MCP003");
    expect(parseConfigText("[1]").findings[0]?.code).toBe("MCP003");
  });
  it("reports missing command (MCP004) and invalid args (MCP007)", () => {
    expect(parseConfigText('{"mcpServers":{"a":{"args":[]}}}').findings[0]?.code).toBe("MCP004");
    expect(
      parseConfigText('{"mcpServers":{"a":{"command":"node","args":"x"}}}').findings[0]?.code,
    ).toBe("MCP007");
    expect(
      parseConfigText('{"mcpServers":{"a":{"command":"node","args":[1]}}}').findings[0]?.code,
    ).toBe("MCP007");
  });
});

describe("env refs and redaction", () => {
  it("finds ${VAR}, ${VAR:-default}, ${env:VAR}, {env:VAR}", () => {
    expect(envRefs("${A} ${B:-x} ${env:C} {env:D}")).toEqual([
      { name: "A", hasDefault: false },
      { name: "B", hasDefault: true },
      { name: "C", hasDefault: false },
      { name: "D", hasDefault: false },
    ]);
    expect(expandEnv("${A}-${B:-def}", { A: "1" })).toBe("1-def");
  });
  it("redacts secrets", () => {
    expect(redact("Authorization: Bearer abc.def.ghi")).not.toContain("abc.def");
    expect(redact('api_key: "supersecretvalue"')).not.toContain("supersecretvalue");
    expect(redact("key sk-1234567890abcdef")).not.toContain("sk-1234");
  });
  it("classifies private hosts", () => {
    for (const h of [
      "localhost",
      "127.0.0.1",
      "10.0.0.5",
      "192.168.1.1",
      "172.16.0.1",
      "::1",
      "box.local",
    ])
      expect(isPrivateHost(h)).toBe(true);
    for (const h of ["example.com", "8.8.8.8", "172.32.0.1"]) expect(isPrivateHost(h)).toBe(false);
  });
});

describe("checkConfig", () => {
  it("missing file -> MCP001, exit 1", async () => {
    const { dir } = await tmpConfig("{}");
    const r = await checkConfig({ cwd: dir, configPath: "nope.json" });
    expect(r.findings[0]?.code).toBe("MCP001");
    expect(exitCodeFor(r)).toBe(1);
  });
  it("no config discovered -> MCP001", async () => {
    const dir = await mkdtemp(path.join(tmpdir(), "mcp-doctor-"));
    const r = await checkConfig({ cwd: dir });
    expect(r.findings[0]?.code).toBe("MCP001");
  });
  it("valid stdio server initializes and lists tools", async () => {
    const { dir, file } = await tmpConfig(stdioConfig("ok"));
    const r = await checkConfig({ cwd: dir, configPath: file, timeoutMs: 5000 });
    expect(r.findings).toEqual([]);
    expect(r.summary.failed).toBe(0);
    expect(r.checks.some((c) => c.label.startsWith("Tools listed (1)"))).toBe(true);
    expect(exitCodeFor(r)).toBe(0);
    expect(formatTerminal(r)).toContain("[PASS] MCP initialization");
    expect(JSON.parse(JSON.stringify(r)).tool).toBe("mcp-doctor");
  });
  it("executable not found -> MCP005 and skips connect", async () => {
    const { dir, file } = await tmpConfig(
      JSON.stringify({ mcpServers: { a: { command: "definitely-not-a-real-binary-xyz" } } }),
    );
    const r = await checkConfig({ cwd: dir, configPath: file });
    expect(r.findings.map((f) => f.code)).toContain("MCP005");
    expect(r.summary.skipped).toBeGreaterThan(0);
  });
  it("missing env var -> MCP006 with name only", async () => {
    const { dir, file } = await tmpConfig(
      JSON.stringify({
        mcpServers: { a: { command: node, args: [fake], env: { KEY: "${MISSING_KEY_XYZ}" } } },
      }),
    );
    const r = await checkConfig({ cwd: dir, configPath: file, env: { PATH: process.env["PATH"] } });
    expect(r.findings.map((f) => f.code)).toContain("MCP006");
    expect(JSON.stringify(r)).toContain("MISSING_KEY_XYZ");
  });
  it("present env var passes", async () => {
    const { dir, file } = await tmpConfig(
      JSON.stringify({
        mcpServers: { a: { command: node, args: [fake, "ok"], env: { KEY: "${PRESENT_KEY}" } } },
      }),
    );
    const r = await checkConfig({
      cwd: dir,
      configPath: file,
      env: { ...process.env, PRESENT_KEY: "v" },
      timeoutMs: 5000,
    });
    expect(r.findings).toEqual([]);
  });
  it("hanging server -> MCP008 timeout and process cleaned up", async () => {
    const { dir, file } = await tmpConfig(stdioConfig("hang"));
    const started = Date.now();
    const r = await checkConfig({ cwd: dir, configPath: file, timeoutMs: 800 });
    expect(r.findings.map((f) => f.code)).toContain("MCP008");
    expect(Date.now() - started).toBeLessThan(10000);
  });
  it("failed initialization -> MCP009", async () => {
    const { dir, file } = await tmpConfig(stdioConfig("fail-init"));
    const r = await checkConfig({ cwd: dir, configPath: file, timeoutMs: 5000 });
    expect(r.findings.map((f) => f.code)).toContain("MCP009");
  });
  it("failed tools/list -> MCP010", async () => {
    const { dir, file } = await tmpConfig(stdioConfig("fail-tools"));
    const r = await checkConfig({ cwd: dir, configPath: file, timeoutMs: 5000 });
    expect(r.findings.map((f) => f.code)).toContain("MCP010");
  });
  it("private HTTP destination blocked by default (MCP011)", async () => {
    const { dir, file } = await tmpConfig(
      JSON.stringify({ mcpServers: { a: { url: "http://127.0.0.1:9999/mcp" } } }),
    );
    const r = await checkConfig({ cwd: dir, configPath: file });
    expect(r.findings.map((f) => f.code)).toContain("MCP011");
    expect(exitCodeFor(r)).toBe(0); // warning
    expect(exitCodeFor(r, true)).toBe(1); // strict
  });
  it("symlink escaping cwd -> MCP011, strict fails fast", async () => {
    const outside = await tmpConfig(stdioConfig("ok"));
    const dir = await mkdtemp(path.join(tmpdir(), "mcp-doctor-"));
    await symlink(outside.file, path.join(dir, ".mcp.json"));
    const r = await checkConfig({ cwd: dir, strict: true });
    expect(r.findings.map((f) => f.code)).toContain("MCP011");
    expect(r.summary.failed).toBe(1);
  });
  it("missing command does not attempt to connect (MCP004)", async () => {
    const { dir, file } = await tmpConfig(
      JSON.stringify({ mcpServers: { a: { args: ["s.js"] } } }),
    );
    const r = await checkConfig({ cwd: dir, configPath: file });
    expect(r.findings.map((f) => f.code)).toContain("MCP004");
    expect(r.summary.skipped).toBe(2);
  });
  it("--no-connect validates only", async () => {
    const { dir, file } = await tmpConfig(stdioConfig("hang"));
    const r = await checkConfig({ cwd: dir, configPath: file, connect: false });
    expect(r.findings).toEqual([]);
    expect(r.summary.skipped).toBe(2);
  });
  it("disabled server is skipped", async () => {
    const { dir, file } = await tmpConfig(
      JSON.stringify({
        mcp: { servers: { a: { type: "local", command: ["nope"], disabled: true } } },
      }),
    );
    const r = await checkConfig({ cwd: dir, configPath: file });
    expect(r.summary.skipped).toBe(1);
  });
});

describe("resolveExecutable and explain and CLI", () => {
  it("resolves node via PATH and absolute path", async () => {
    expect(await resolveExecutable("node", process.env, process.cwd())).toBeTruthy();
    expect(await resolveExecutable(node, process.env, process.cwd())).toBe(node);
    expect(await resolveExecutable("nope-xyz", process.env, process.cwd())).toBeUndefined();
  });
  it("explain returns registry entries", () => {
    expect(explain("MCP005")?.title).toBe("Executable not found");
    expect(explain("mcp001")?.code).toBe("MCP001");
    expect(explain("MCP999")).toBeUndefined();
  });
  it("CLI help and explain work", async () => {
    const program = createProgram();
    let out = "";
    program.configureOutput({ writeOut: (s) => (out += s) });
    program.exitOverride();
    await expect(program.parseAsync(["node", "cli", "--help"])).rejects.toThrow();
    expect(out).toContain("check");
    const p2 = createProgram();
    let out2 = "";
    const orig = console.log;
    console.log = (s: string) => (out2 += s);
    try {
      await p2.parseAsync(["node", "cli", "explain", "MCP008"]);
    } finally {
      console.log = orig;
    }
    expect(out2).toContain("Server startup timeout");
  });
});
