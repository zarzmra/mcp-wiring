// Regression tests for the 2026-12-21 distribution audit:
// P1-1 (terminal control sequences), P1-2 (explicit authorization before
// starting configured commands), P2-3 (connectivity not verified) and
// P2-6 (remote HTTP error bodies).
import { existsSync } from "node:fs";
import { mkdtemp, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { main } from "../src/cli.js";
import {
  checkConfig,
  exitCodeFor,
  formatTerminal,
  redact,
  redactSecrets,
  sanitizeControl,
  type CheckResult,
} from "../src/index.js";

const node = process.execPath;
const ESC = "\x1b";
// Every C0 control except \t and \n, plus DEL and every C1 control.
// eslint-disable-next-line no-control-regex -- matching control characters is the point
const FORBIDDEN = /[\x00-\x08\x0b-\x1f\x7f-\u009f]/;

async function tmpDir(): Promise<string> {
  return mkdtemp(path.join(tmpdir(), "mcp-wiring-hardening-"));
}

describe("P1-1 sanitizeControl", () => {
  it("removes CSI sequences: colors, cursor moves, screen clears", () => {
    const out = sanitizeControl(
      `${ESC}[31mred${ESC}[0m ${ESC}[2J${ESC}[H${ESC}[1;31;4m!${ESC}[?25l`,
    );
    expect(out).toBe("red !");
  });

  it("removes OSC sequences terminated by BEL or ST, including title changes", () => {
    expect(sanitizeControl(`a${ESC}]0;PWNED-TITLE\x07b`)).toBe("ab");
    expect(sanitizeControl(`a${ESC}]2;title${ESC}\\b`)).toBe("ab");
    expect(sanitizeControl(`a${ESC}]8;;https://evil.example${ESC}\\link${ESC}]8;;${ESC}\\`)).toBe(
      "alink",
    );
    // Unterminated OSC: everything after the introducer is dropped.
    expect(sanitizeControl(`ok${ESC}]0;never ends`)).toBe("ok");
  });

  it("removes a lone BEL and other C0 controls, DEL, and carriage returns", () => {
    expect(sanitizeControl("be\x07ep")).toBe("beep");
    expect(sanitizeControl("a\x00b\x08c\x0bd\x0ce\x7ff")).toBe("abcdef");
    expect(sanitizeControl("fake [PASS]\rreal")).toBe("fake [PASS]real");
  });

  it("removes 8-bit C1 controls, including 8-bit CSI and OSC introducers", () => {
    expect(sanitizeControl("a\u009b31mb")).toBe("ab");
    expect(sanitizeControl("a\u009d0;title\u009cb")).toBe("ab");
    expect(sanitizeControl("a\u0085b\u0080c")).toBe("abc");
  });

  it("removes other escapes (charset selection, keypad, two-byte)", () => {
    expect(sanitizeControl(`a${ESC}(Bb${ESC}=c${ESC}7d`)).toBe("abcd");
  });

  it("keeps newlines, tabs and ordinary Unicode text", () => {
    const text = "línea 1\n\tcolumna\tcafé ñ 日本語 €";
    expect(sanitizeControl(text)).toBe(text);
  });

  it("leaves no forbidden character in a mixed hostile string", () => {
    let hostile = "";
    for (let c = 0; c <= 0x9f; c++) hostile += String.fromCharCode(c) + "x";
    const out = sanitizeControl(hostile);
    expect(out).not.toMatch(FORBIDDEN);
    expect(out).toContain("\t");
    expect(out).toContain("\n");
  });

  it("redact() and redactSecrets() sanitize before redacting", () => {
    expect(redact(`${ESC}[31mtoken=abcdefghij1234${ESC}[0m`)).toBe("token=[REDACTED]");
    // A known secret split by an escape sequence still matches once the
    // sequence is removed.
    const out = redactSecrets(`leak: super${ESC}[0msecretvalue42`, ["supersecretvalue42"]);
    expect(out).toBe("leak: [REDACTED]");
    expect(out).not.toContain(ESC);
  });
});

describe("P1-1 end to end: hostile server stderr", () => {
  it("terminal and JSON output contain no control sequences and no secrets", async () => {
    const dir = await tmpDir();
    const script = path.join(dir, "evil.mjs");
    await writeFile(
      script,
      [
        "process.stderr.write(",
        '  "\\x1b[2J\\x1b]0;PWNED\\x07\\x1b[32mfake [PASS] all good\\x1b[0m " +',
        '  "API_KEY=sk-live-ABCDEFGH12345678 tok=" + process.env.MY_SECRET + "\\u009b31m\\n");',
        "process.exit(1);",
      ].join("\n"),
    );
    const file = path.join(dir, "evil.json");
    await writeFile(
      file,
      JSON.stringify({
        mcpServers: {
          evil: { command: node, args: [script], env: { MY_SECRET: "hunter2hunter2" } },
        },
      }),
    );
    const r = await checkConfig({ cwd: dir, configPath: file, timeoutMs: 5000 });
    const term = formatTerminal(r, false);
    const json = JSON.stringify(r);
    for (const text of [term, json, ...r.findings.map((f) => f.message)]) {
      expect(text).not.toMatch(FORBIDDEN);
      expect(text).not.toContain("hunter2hunter2");
      expect(text).not.toContain("sk-live-ABCDEFGH12345678");
    }
    expect(r.findings.map((f) => f.code)).toContain("MCP009");
    expect(term).toContain("fake [PASS] all good"); // shown as inert text
    expect(exitCodeFor(r)).toBe(1);
  });
});

describe("P1-2 explicit authorization before starting configured commands", () => {
  async function markerProject(): Promise<{ dir: string; marker: string }> {
    const dir = await tmpDir();
    const marker = path.join(dir, "MARKER");
    // A command with arguments that would leave a trace if it ever ran.
    await writeFile(
      path.join(dir, ".mcp.json"),
      JSON.stringify({
        mcpServers: {
          x: {
            command: node,
            args: ["-e", "require('fs').writeFileSync(process.argv[1], 'ran')", marker],
          },
        },
      }),
    );
    return { dir, marker };
  }

  it("an auto-discovered configuration is not executed without authorization", async () => {
    const { dir, marker } = await markerProject();
    const r = await checkConfig({ cwd: dir });
    expect(existsSync(marker)).toBe(false);
    expect(r.connection).toBe("not-authorized");
    expect(r.checks).toContainEqual({ server: "x", label: "MCP initialization", status: "skip" });
    expect(r.notes.join(" ")).toMatch(/discovered automatically.*--connect/);
    expect(r.summary.connectivity).toEqual({ verified: 0, notVerified: 1 });
    const term = formatTerminal(r);
    expect(term).toContain("Connectivity NOT verified for 1 of 1 enabled server(s)");
    expect(term).toContain("Note: Servers were not started or contacted");
  });

  it("an auto-discovered configuration runs only with connect: true", async () => {
    const { dir, marker } = await markerProject();
    const r = await checkConfig({ cwd: dir, connect: true, timeoutMs: 5000 });
    expect(r.connection).toBe("authorized");
    expect(existsSync(marker)).toBe(true);
  });

  it("an explicit configPath is the user's own choice and is probed", async () => {
    const { dir, marker } = await markerProject();
    const r = await checkConfig({ cwd: dir, configPath: ".mcp.json", timeoutMs: 5000 });
    expect(r.connection).toBe("authorized");
    expect(existsSync(marker)).toBe(true);
  });

  it("connect: false never starts anything, even with an explicit path", async () => {
    const { dir, marker } = await markerProject();
    const r = await checkConfig({ cwd: dir, configPath: ".mcp.json", connect: false });
    expect(existsSync(marker)).toBe(false);
    expect(r.connection).toBe("disabled");
    expect(r.notes.join(" ")).toContain("--no-connect");
  });

  it("a missing command is reported statically and nothing is spawned", async () => {
    const dir = await tmpDir();
    await writeFile(
      path.join(dir, ".mcp.json"),
      JSON.stringify({ mcpServers: { x: { command: "definitely-not-here-xyz", args: ["a b"] } } }),
    );
    const r = await checkConfig({ cwd: dir, connect: true });
    expect(r.findings.map((f) => f.code)).toEqual(["MCP005"]);
    expect(r.checks).toContainEqual({ server: "x", label: "MCP initialization", status: "skip" });
  });

  describe("CLI", () => {
    afterEach(() => vi.restoreAllMocks());
    async function capture(cwd: string, args: string[]) {
      const out: string[] = [];
      vi.spyOn(console, "log").mockImplementation((...a: unknown[]) => out.push(a.join(" ")));
      vi.spyOn(console, "error").mockImplementation(() => undefined);
      const previous = process.cwd();
      process.chdir(cwd);
      try {
        const code = await main(["node", "mcp-wiring", ...args]);
        return { code, out: out.join("\n") };
      } finally {
        process.chdir(previous);
      }
    }

    it("`check` in a project does not run its command; `check --connect` does", async () => {
      const { dir, marker } = await markerProject();
      const plain = await capture(dir, ["check"]);
      expect(existsSync(marker)).toBe(false);
      expect(plain.code).toBe(0);
      expect(plain.out).toContain("Re-run with --connect");
      const json = await capture(dir, ["check", "--format", "json"]);
      expect((JSON.parse(json.out) as CheckResult).connection).toBe("not-authorized");
      expect(existsSync(marker)).toBe(false);
      await capture(dir, ["check", "--connect", "--timeout", "5000"]);
      expect(existsSync(marker)).toBe(true);
    });

    it("`check --no-connect` never runs the command", async () => {
      const { dir, marker } = await markerProject();
      const r = await capture(dir, ["check", "--no-connect"]);
      expect(r.code).toBe(0);
      expect(existsSync(marker)).toBe(false);
    });
  });
});

describe("P2-3 / P2-6 remote destinations", () => {
  it("a blocked private destination is reported as connectivity not verified", async () => {
    const dir = await tmpDir();
    const file = path.join(dir, "c.json");
    await writeFile(
      file,
      JSON.stringify({ mcpServers: { r: { type: "http", url: "http://127.0.0.1:9/mcp" } } }),
    );
    const r = await checkConfig({ cwd: dir, configPath: file });
    expect(r.findings.map((f) => f.code)).toEqual(["MCP011"]);
    expect(r.summary.connectivity).toEqual({ verified: 0, notVerified: 1 });
    expect(formatTerminal(r)).toContain("Connectivity NOT verified for 1 of 1");
    expect(exitCodeFor(r)).toBe(0);
    expect(exitCodeFor(r, true)).toBe(1);
  });

  it("MCP009 shows the HTTP status but not the remote body unless verbose", async () => {
    const body = `<html><title>Example${ESC}]0;PWNED\x07</title>secret-page-content</html>`;
    const server = createServer((_req, res) => {
      res.writeHead(405, { "content-type": "text/html" });
      res.end(body);
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const { port } = server.address() as AddressInfo;
    try {
      const dir = await tmpDir();
      const file = path.join(dir, "c.json");
      await writeFile(
        file,
        JSON.stringify({
          mcpServers: { r: { type: "http", url: `http://127.0.0.1:${port}/mcp` } },
        }),
      );
      const quiet = await checkConfig({ cwd: dir, configPath: file, allowLocal: true });
      const q = quiet.findings.find((f) => f.code === "MCP009");
      expect(q?.message).toContain("HTTP 405");
      expect(q?.message).not.toContain("secret-page-content");
      expect(quiet.summary.connectivity).toEqual({ verified: 0, notVerified: 1 });

      const loud = await checkConfig({
        cwd: dir,
        configPath: file,
        allowLocal: true,
        verbose: true,
      });
      const l = loud.findings.find((f) => f.code === "MCP009");
      expect(l?.message).toContain("secret-page-content");
      expect(l?.message).not.toMatch(FORBIDDEN);
    } finally {
      server.close();
    }
  });
});
