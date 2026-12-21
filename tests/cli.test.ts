import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { isEntryPoint, main } from "../src/cli.js";

const argv = (...args: string[]) => ["node", "mcp-wiring", ...args];

afterEach(() => vi.restoreAllMocks());

async function capture(args: string[]) {
  const out: string[] = [];
  const err: string[] = [];
  vi.spyOn(console, "log").mockImplementation((...a: unknown[]) => out.push(a.join(" ")));
  vi.spyOn(console, "error").mockImplementation((...a: unknown[]) => err.push(a.join(" ")));
  const code = await main(argv(...args));
  return { code, out: out.join("\n"), err: err.join("\n") };
}

async function configFile(content: string): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), "mcp-wiring-cli-"));
  const file = path.join(dir, ".mcp.json");
  await writeFile(file, content);
  return file;
}

describe("cli main (coverage: cli.ts branches)", () => {
  it("no arguments prints help to stderr and exits 2", async () => {
    const r = await capture([]);
    expect(r.code).toBe(2);
    expect(r.err).toContain("mcp-wiring");
  });

  it("unknown option is a usage error (exit 2), --help exits 0", async () => {
    expect((await capture(["--nope"])).code).toBe(2);
    expect((await capture(["--help"])).code).toBe(0);
    expect((await capture(["--version"])).code).toBe(0);
  });

  it("explain prints a known code and rejects an unknown one with exit 2", async () => {
    const ok = await capture(["explain", "MCP005"]);
    expect(ok.code).toBe(0);
    expect(ok.out).toContain("MCP005");
    const bad = await capture(["explain", "MCP999"]);
    expect(bad.code).toBe(2);
    expect(bad.err).toContain("Unknown diagnostic code");
  });

  it("check rejects invalid --format and --timeout with exit 2", async () => {
    expect((await capture(["check", "--format", "yaml"])).code).toBe(2);
    expect((await capture(["check", "--timeout", "abc"])).code).toBe(2);
    expect((await capture(["check", "--timeout", "0"])).code).toBe(2);
    expect((await capture(["check", "--timeout", "-5"])).code).toBe(2);
  });

  it("check --no-connect on a valid config: terminal and JSON output, exit 0", async () => {
    const file = await configFile(
      JSON.stringify({ mcpServers: { a: { command: "node", args: ["server.js"] } } }),
    );
    const term = await capture(["check", "--config", file, "--no-connect"]);
    expect(term.code).toBe(0);
    expect(term.out.length).toBeGreaterThan(0);
    const json = await capture([
      "check",
      "--config",
      file,
      "--no-connect",
      "--format",
      "json",
      "--strict",
      "--allow-local",
      "--timeout",
      "5000",
    ]);
    expect(json.code).toBe(0);
    expect(JSON.parse(json.out).tool).toBe("mcp-wiring");
  });

  it("check on a broken config exits 1", async () => {
    const file = await configFile("{ not json");
    const r = await capture(["check", "--config", file, "--no-connect"]);
    expect(r.code).toBe(1);
  });

  it("isEntryPoint is false for missing/nonexistent argv[1]", () => {
    expect(isEntryPoint(undefined)).toBe(false);
    expect(isEntryPoint("/definitely/not/here/cli.js")).toBe(false);
  });
});
