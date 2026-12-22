// Branch-coverage tests for behavior that must hold on every platform,
// including Windows CI where the POSIX-only tests (bin symlink, FIFO) are
// skipped. Everything here uses cross-platform APIs only: tmpdirs, Node
// fixtures, a loopback HTTP server, and injected DNS resolvers. No
// symlinks, signals, FIFOs, or shell.
import { chmod, mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  checkConfig,
  envRefs,
  exitCodeFor,
  expandEnv,
  formatTerminal,
  isPrivateHost,
  parseConfigText,
  redact,
  redactSecrets,
  resolveExecutable,
  validateHttpDestination,
  type CheckResult,
} from "../src/index.js";
import { isEntryPoint, main } from "../src/cli.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const fake = path.join(here, "fixtures", "fake-mcp-server.mjs");
const node = process.execPath;

async function tmpDir(): Promise<string> {
  return mkdtemp(path.join(tmpdir(), "mcp-wiring-branches-"));
}
async function tmpConfig(
  content: string,
  name = ".mcp.json",
): Promise<{ dir: string; file: string }> {
  const dir = await tmpDir();
  const file = path.join(dir, name);
  await writeFile(file, content);
  return { dir, file };
}
const codes = (text: string) => parseConfigText(text).findings.map((f) => f.code);

afterEach(() => vi.restoreAllMocks());

describe("parseConfigText structure validation", () => {
  it("rejects non-object env/headers and non-string values (MCP003)", () => {
    expect(codes('{"mcpServers":{"a":{"command":"node","env":"x"}}}')).toEqual(["MCP003"]);
    expect(codes('{"mcpServers":{"a":{"command":"node","env":{"K":1}}}}')).toEqual(["MCP003"]);
    expect(codes('{"mcpServers":{"a":{"command":"node","env":[]}}}')).toEqual(["MCP003"]);
    expect(codes('{"mcpServers":{"a":{"url":"https://example.com","headers":"x"}}}')).toEqual([
      "MCP003",
    ]);
    expect(
      codes('{"mcpServers":{"a":{"url":"https://example.com","headers":{"X":true}}}}'),
    ).toEqual(["MCP003"]);
    // Bad env/headers degrade to empty records, never to the raw value.
    const p = parseConfigText(
      '{"mcpServers":{"a":{"command":"node","env":{"K":1}},"b":{"url":"https://example.com","headers":42}}}',
    );
    expect(p.servers[0]?.env).toEqual({});
    expect(p.servers[1]?.headers).toEqual({});
  });

  it("remote entries without a usable url are MCP003, in every format", () => {
    expect(codes('{"mcpServers":{"a":{"type":"http"}}}')).toEqual(["MCP003"]);
    expect(codes('{"mcpServers":{"a":{"type":"streamable-http","url":""}}}')).toEqual(["MCP003"]);
    expect(codes('{"servers":{"a":{"type":"sse"}}}')).toEqual(["MCP003"]);
    const p = parseConfigText('{"mcpServers":{"a":{"type":"streamable-http","url":"https://x"}}}');
    expect(p.servers[0]?.transport).toBe("http");
    expect(p.findings).toEqual([]);
  });

  it("OpenCode remote: missing url and bad headers are both reported", () => {
    const p = parseConfigText('{"mcp":{"a":{"type":"remote","headers":{"X":1}}}}');
    expect(p.findings.map((f) => f.code)).toEqual(["MCP003", "MCP003"]);
    expect(p.servers[0]).toMatchObject({ transport: "http", headers: {} });
    expect(p.servers[0]?.url).toBeUndefined();
    const ok = parseConfigText(
      '{"mcp":{"a":{"type":"remote","url":"https://example.com/mcp","headers":{"X":"y"}}}}',
    );
    expect(ok.findings).toEqual([]);
    expect(ok.servers[0]?.headers).toEqual({ X: "y" });
  });

  it("OpenCode local: missing, non-array, empty and non-string commands", () => {
    expect(codes('{"mcp":{"a":{"type":"local"}}}')).toEqual(["MCP004"]);
    expect(codes('{"mcp":{"a":{"type":"local","command":"node s.js"}}}')).toEqual(["MCP007"]);
    expect(codes('{"mcp":{"a":{"type":"local","command":[]}}}')).toEqual(["MCP007"]);
    expect(codes('{"mcp":{"a":{"type":"local","command":["node",1]}}}')).toEqual(["MCP007"]);
    const p = parseConfigText('{"mcp":{"a":{"type":"local","command":["node"]}}}');
    expect(p.servers[0]).toMatchObject({ command: "node", args: [] });
  });

  it("OpenCode local: environment validation and env fallback", () => {
    expect(
      codes('{"mcp":{"a":{"type":"local","command":["node"],"environment":{"K":1}}}}'),
    ).toEqual(["MCP003"]);
    expect(codes('{"mcp":{"a":{"type":"local","command":["node"],"environment":"x"}}}')).toEqual([
      "MCP003",
    ]);
    const fallback = parseConfigText(
      '{"mcp":{"a":{"type":"local","command":["node"],"env":{"K":"v"}}}}',
    );
    expect(fallback.servers[0]?.env).toEqual({ K: "v" });
    // environment wins over env when both are present.
    const both = parseConfigText(
      '{"mcp":{"a":{"type":"local","command":["node"],"environment":{"A":"1"},"env":{"B":"2"}}}}',
    );
    expect(both.servers[0]?.env).toEqual({ A: "1" });
  });

  it("disabled servers keep their transport shape without validation", () => {
    const p = parseConfigText(
      JSON.stringify({
        mcpServers: {
          a: { disabled: true, url: "https://example.com/mcp" },
          b: { disabled: true, type: "remote" },
          c: { enabled: false, url: 42 },
          d: { disabled: true, command: "node" },
        },
      }),
    );
    expect(p.findings).toEqual([]);
    expect(p.servers.map((s) => [s.name, s.transport, s.url])).toEqual([
      ["a", "http", "https://example.com/mcp"],
      ["b", "http", undefined],
      ["c", "stdio", undefined],
      ["d", "stdio", undefined],
    ]);
    expect(p.servers.every((s) => s.disabled)).toBe(true);
  });

  it("empty server maps and non-object roots are diagnosed, not accepted", () => {
    expect(codes('{"mcpServers":{}}')).toEqual(["MCP003"]);
    expect(codes('{"servers":{}}')).toEqual(["MCP003"]);
    expect(codes('{"mcp":{}}')).toEqual(["MCP003"]);
    expect(parseConfigText('{"mcpServers":{}}').findings[0]?.message).toContain("no MCP servers");
    for (const root of ["null", '"text"', "42", "true"])
      expect(codes(root), root).toEqual(["MCP003"]);
    // A non-object mcpServers value is not a supported shape at all.
    expect(codes('{"mcpServers":[]}')).toEqual(["MCP012"]);
    expect(codes('{"mcpServers":"x"}')).toEqual(["MCP012"]);
    // mcpServers takes precedence over servers, even when empty.
    const p = parseConfigText('{"mcpServers":{},"servers":{"a":{"command":"node"}}}');
    expect(p.format).toBe("mcpServers");
    expect(p.servers).toEqual([]);
  });

  it("opencode mcp.servers that is not an object falls back to mcp entries", () => {
    const p = parseConfigText(
      '{"mcp":{"servers":"nope","a":{"type":"remote","url":"https://example.com/mcp"}}}',
    );
    expect(p.format).toBe("opencode");
    expect(p.findings.map((f) => f.code)).toEqual(["MCP003"]);
    expect(p.servers.map((s) => s.name)).toEqual(["a"]);
  });

  it("empty command, non-string type and null args", () => {
    expect(codes('{"mcpServers":{"a":{"command":""}}}')).toEqual(["MCP004"]);
    expect(codes('{"mcpServers":{"a":{"command":42}}}')).toEqual(["MCP004"]);
    const p = parseConfigText('{"mcpServers":{"a":{"type":42,"command":"node"}}}');
    expect(p.findings).toEqual([]);
    expect(p.servers[0]?.transport).toBe("stdio");
    expect(codes('{"mcpServers":{"a":{"command":"node","args":null}}}')).toEqual(["MCP007"]);
  });

  it("invalid JSON without a position still reports MCP002 cleanly", () => {
    for (const text of ["", "   ", "\n\n"]) {
      const p = parseConfigText(text);
      expect(p.format).toBe("unknown");
      expect(p.findings[0]?.code).toBe("MCP002");
      expect(p.findings[0]?.message).toBe("Invalid JSON.");
    }
    const withPos = parseConfigText('{\n  "mcpServers": {\n}');
    expect(withPos.findings[0]?.message).toMatch(/line \d+, column \d+/);
  });
});

describe("envRefs and expandEnv host variables", () => {
  it("expands {env:VAR} and ${env:VAR} from the environment", () => {
    expect(expandEnv("{env:A}-${env:B}", { A: "1", B: "2" })).toBe("1-2");
    expect(expandEnv("{env:MISSING}", {})).toBe("");
    expect(envRefs("{env:workspaceFolder}")).toEqual([
      { name: "workspaceFolder", hasDefault: false },
    ]);
  });

  it("host variables resolve locally when possible, stay literal otherwise", () => {
    expect(expandEnv("${workspaceFolder}/s.js", {})).toBe("${workspaceFolder}/s.js");
    expect(expandEnv("${cwd}", {}, "/work/proj")).toBe("/work/proj");
    expect(expandEnv("${cwd}", {})).toBe("${cwd}");
    expect(expandEnv("${workspaceFolderBasename}", {})).toBe("${workspaceFolderBasename}");
    expect(expandEnv("${userHome}/x", { HOME: "/home/u" })).toBe("/home/u/x");
    expect(expandEnv("${userHome}/x", {})).toBe("${userHome}/x");
    expect(expandEnv("a${pathSeparator}b", {})).toBe(`a${path.sep}b`);
    // Host-only values are left for the editor to substitute.
    expect(expandEnv("${file}", { file: "nope" }, "/work")).toBe("${file}");
    expect(expandEnv("${selectedText}", {}, "/work")).toBe("${selectedText}");
    expect(envRefs("${file} ${pathSeparator}")).toEqual([
      { name: "file", hasDefault: false, host: true },
      { name: "pathSeparator", hasDefault: false, host: true },
    ]);
  });

  it("defaults: empty default, default used only when unset", () => {
    expect(expandEnv("${A:-}", {})).toBe("");
    expect(expandEnv("${A:-fallback}", { A: "" })).toBe("");
    expect(expandEnv("${A:-fallback}", {})).toBe("fallback");
    expect(envRefs("${A:-}")).toEqual([{ name: "A", hasDefault: true }]);
    expect(expandEnv("no refs at all", {})).toBe("no refs at all");
    expect(envRefs("no refs")).toEqual([]);
  });
});

describe("redact and redactSecrets shapes", () => {
  it("redacts Digest/Token schemes, quoted and provider-shaped secrets", () => {
    const cases: [string, string][] = [
      ["Authorization: Digest 0123456789abcdef0123456789abcdef", "0123456789abcdef"],
      [
        'Authorization: Digest username="u", response="0123456789abcdef0123456789abcdef"',
        "0123456789abcdef",
      ],
      ["Token abcdefghijklmnopqrstuvwxyz", "abcdefghijklmnopqrstuvwxyz"],
      ["password='correct horse battery'", "correct horse"],
      ['"refresh_token": "refreshvalue123456"', "refreshvalue123456"],
      ["session_id=sessionvalue123456", "sessionvalue123456"],
      ["cookie: cookievalue123456", "cookievalue123456"],
      ["key ghp_1234567890abcdefghij here", "ghp_1234567890"],
      ["key github_pat_1234567890abcdefghij here", "github_pat_1234"],
      ["key xoxb-1234567890-abcdefghij here", "xoxb-1234567890"],
      ["key glpat-1234567890abcdefghij here", "glpat-1234567890"],
      ["key npm_1234567890abcdefghij here", "npm_1234567890"],
      ["key rk_live_1234567890abcdefghij here", "rk_live_1234567890"],
      ["key pk_test_1234567890abcdefghij here", "pk_test_1234567890"],
      ["key AIza1234567890abcdefghijklmnopqrstuv here", "AIza1234567890"],
      ["fetch https://alice@example.com/mcp", "alice@"],
      ["fetch postgres://user:dbpass123@db.example.com/app", "dbpass123"],
    ];
    for (const [input, secret] of cases) {
      expect(redact(input), input).not.toContain(secret);
      expect(redact(input), input).toContain("[REDACTED]");
    }
    // Ordinary words that merely contain a sensitive substring survive.
    expect(redact("the author is zarzmra, token count is 3")).toContain("zarzmra");
  });

  it("redactSecrets removes every occurrence, ignores short/empty values", () => {
    expect(redactSecrets("a secret-value b secret-value c", ["secret-value"])).toBe(
      "a [REDACTED] b [REDACTED] c",
    );
    expect(redactSecrets("alpha beta", ["alpha", "beta"])).toBe("[REDACTED] [REDACTED]");
    // Values shorter than 4 chars are too collision-prone to scrub.
    expect(redactSecrets("abc abc", ["abc", ""])).toBe("abc abc");
    expect(redactSecrets("nothing to hide", [])).toBe("nothing to hide");
  });
});

describe("isPrivateHost IPv4 ranges and malformed input", () => {
  it("classifies every special-purpose IPv4 range", () => {
    for (const h of [
      "0.1.2.3",
      "10.255.255.255",
      "100.64.0.1",
      "100.127.0.1",
      "127.255.0.1",
      "169.254.169.254",
      "172.16.0.1",
      "172.31.255.255",
      "192.0.0.1",
      "192.0.2.1",
      "192.88.99.1",
      "192.168.0.1",
      "198.18.0.1",
      "198.19.255.255",
      "198.51.100.1",
      "203.0.113.1",
      "224.0.0.1",
      "240.0.0.1",
      "255.255.255.255",
    ])
      expect(isPrivateHost(h), h).toBe(true);
  });

  it("does not flag public addresses next to the private ranges", () => {
    for (const h of [
      "1.1.1.1",
      "9.255.255.255",
      "11.0.0.1",
      "100.63.255.255",
      "100.128.0.1",
      "126.0.0.1",
      "128.0.0.1",
      "169.253.0.1",
      "169.255.0.1",
      "172.15.0.1",
      "172.32.0.1",
      "192.0.1.1",
      "192.0.3.1",
      "192.88.98.1",
      "192.88.100.1",
      "192.167.0.1",
      "192.169.0.1",
      "198.17.0.1",
      "198.20.0.1",
      "198.51.99.1",
      "198.51.101.1",
      "203.0.112.1",
      "203.0.114.1",
      "223.255.255.255",
    ])
      expect(isPrivateHost(h), h).toBe(false);
  });

  it("integer and hex IPv4 forms, and out-of-range values", () => {
    expect(isPrivateHost("2130706433")).toBe(true); // 127.0.0.1
    expect(isPrivateHost("0x7f000001")).toBe(true);
    expect(isPrivateHost("0x08080808")).toBe(false); // 8.8.8.8
    expect(isPrivateHost("134744072")).toBe(false); // 8.8.8.8
    expect(isPrivateHost("4294967295")).toBe(true); // 255.255.255.255
    expect(isPrivateHost("4294967296")).toBe(false); // out of IPv4 range
    expect(isPrivateHost("999.1.1.1")).toBe(false);
    expect(isPrivateHost("1.2.3")).toBe(false);
    expect(isPrivateHost("1.2.3.x")).toBe(false);
    expect(isPrivateHost("example.com")).toBe(false);
    expect(isPrivateHost("")).toBe(false);
  });

  it("local names are case/whitespace/trailing-dot tolerant", () => {
    expect(isPrivateHost("  LOCALHOST.  ")).toBe(true);
    expect(isPrivateHost("App.LocalHost")).toBe(true);
    expect(isPrivateHost("printer.local.")).toBe(true);
    expect(isPrivateHost("db.internal")).toBe(true);
    expect(isPrivateHost("localhost.example.com")).toBe(false);
    expect(isPrivateHost("notlocalhost")).toBe(false);
    expect(isPrivateHost("example.local.com")).toBe(false);
  });
});

describe("isPrivateHost IPv6 ranges and malformed input", () => {
  it("classifies special-purpose IPv6 ranges", () => {
    for (const h of [
      "::",
      "::1",
      "64:ff9b::a9fe:a9fe", // NAT64 -> 169.254.169.254
      "64:ff9b:1::1", // local-use NAT64
      "100::1", // discard
      "100:0:0:0::1",
      "2001::1", // Teredo
      "2001:db8::1", // documentation
      "2001:10::1", // ORCHID
      "2001:1f::1",
      "2001:20::1", // ORCHIDv2
      "2001:2f::1",
      "2002:7f00:1::", // 6to4 -> 127.0.0.1
      "fc00::1",
      "fdff::1",
      "fe80::1",
      "febf::1",
      "ff00::1",
      "::ffff:127.0.0.1",
      "[::ffff:10.0.0.1]",
      "fe80::1%eth0",
    ])
      expect(isPrivateHost(h), h).toBe(true);
  });

  it("does not flag public IPv6 addresses", () => {
    for (const h of [
      "2606:4700:4700::1111",
      "2001:4860:4860::8888",
      "2001:db9::1",
      "2001:30::1",
      "64:ff9b::808:808", // NAT64 -> 8.8.8.8
      "2002:808:808::", // 6to4 -> 8.8.8.8
      "::ffff:8.8.8.8",
    ])
      expect(isPrivateHost(h), h).toBe(false);
  });

  // This suite used to list fec0::1 as public. IANA registers fec0::/10 as
  // "Reserved by IETF" (formerly site-local, RFC 3879), not as global unicast,
  // so no public server can be there. Full policy: security-regressions.test.ts.
  it("fec0::/10 is not a public range", () => {
    expect(isPrivateHost("fec0::1")).toBe(true);
  });

  it("malformed IPv6 fails closed", () => {
    for (const h of [
      "1::2::3",
      "gggg::1",
      "1:2:3",
      "1:2:3:4:5:6:7:8:9",
      "1:2:3:4:5:6:7:8::9",
      "::ffff:999.1.1.1",
      "12345::1",
      ":::",
    ])
      expect(isPrivateHost(h), h).toBe(true);
    // A full uncompressed public address parses fine.
    expect(isPrivateHost("2606:4700:4700:0:0:0:0:1111")).toBe(false);
  });
});

describe("validateHttpDestination", () => {
  it("private literal/name is rejected without any DNS lookup", async () => {
    let calls = 0;
    const counting = async () => {
      calls += 1;
      return ["8.8.8.8"];
    };
    for (const url of ["http://127.0.0.1:9/mcp", "http://localhost/mcp", "http://[::1]/mcp"]) {
      await expect(
        validateHttpDestination(new URL(url), { resolveHost: counting }),
      ).resolves.toMatchObject({ ok: false, reason: "private-host" });
    }
    expect(calls).toBe(0);
    // allowLocal short-circuits even a private literal.
    await expect(
      validateHttpDestination(new URL("http://127.0.0.1/mcp"), {
        allowLocal: true,
        resolveHost: counting,
      }),
    ).resolves.toEqual({ ok: true });
    expect(calls).toBe(0);
  });

  it("DNS answers: public v6 ok, private v6 and mixed answers blocked", async () => {
    const url = new URL("https://mcp.example.com/mcp");
    await expect(
      validateHttpDestination(url, { resolveHost: async () => ["2606:4700:4700::1111"] }),
    ).resolves.toEqual({ ok: true });
    await expect(
      validateHttpDestination(url, { resolveHost: async () => ["fe80::1"] }),
    ).resolves.toMatchObject({ ok: false, reason: "private-dns" });
    await expect(
      validateHttpDestination(url, {
        resolveHost: async () => ["2606:4700:4700::1111", "10.0.0.5"],
      }),
    ).resolves.toMatchObject({ ok: false, reason: "private-dns" });
    await expect(
      validateHttpDestination(url, { resolveHost: async () => ["::ffff:169.254.169.254"] }),
    ).resolves.toMatchObject({ ok: false, reason: "private-dns" });
  });
});

describe("resolveExecutable", () => {
  it("resolves relative paths against cwd and rejects missing ones", async () => {
    const dir = await tmpDir();
    await writeFile(path.join(dir, "server.mjs"), "// fixture\n");
    await mkdir(path.join(dir, "bin"));
    await writeFile(path.join(dir, "bin", "tool"), "// fixture\n");
    // X_OK needs the execute bit on POSIX; chmod is a no-op for it on Windows.
    await chmod(path.join(dir, "server.mjs"), 0o755);
    await chmod(path.join(dir, "bin", "tool"), 0o755);
    expect(await resolveExecutable("./server.mjs", {}, dir)).toBe(path.join(dir, "server.mjs"));
    expect(await resolveExecutable("bin/tool", {}, dir)).toBe(path.join(dir, "bin", "tool"));
    expect(await resolveExecutable("./missing.mjs", {}, dir)).toBeUndefined();
    expect(await resolveExecutable(path.join(dir, "missing"), {}, dir)).toBeUndefined();
  });

  it("PATH lookup: missing/empty PATH finds nothing, node dir finds node", async () => {
    const dir = await tmpDir();
    expect(await resolveExecutable("node", {}, dir)).toBeUndefined();
    expect(await resolveExecutable("node", { PATH: "" }, dir)).toBeUndefined();
    expect(await resolveExecutable("node", { PATH: dir }, dir)).toBeUndefined();
    const nodeDir = path.dirname(node);
    const resolved = await resolveExecutable(
      "node",
      { PATH: nodeDir, PATHEXT: ".EXE;.CMD;.BAT" },
      dir,
    );
    expect(resolved).toBeTruthy();
    expect(path.dirname(resolved as string)).toBe(nodeDir);
  });
});

describe("formatTerminal and exitCodeFor", () => {
  const result: CheckResult = {
    tool: "mcp-wiring",
    version: "0.1.0",
    configFile: ".mcp.json",
    format: "mcpServers",
    servers: ["alpha", "beta"],
    summary: { passed: 1, failed: 1, skipped: 1 },
    checks: [
      { label: "Configuration parsed", status: "pass" },
      { server: "alpha", label: "MCP initialization", status: "pass" },
      { server: "alpha", label: "Tools listed", status: "skip" },
      { server: "beta", label: "MCP initialization", status: "fail" },
    ],
    findings: [
      {
        code: "MCP009",
        severity: "error",
        server: "beta",
        message: 'Server "beta" failed: Bearer abcdefghijklmnopqrstuvwxyz',
        remediation: "Check stderr.",
      },
    ],
  };

  it("color output paints pass/fail/skip and the title", () => {
    const colored = formatTerminal(result, true);
    expect(colored).toContain("\x1b[1mmcp-wiring\x1b[0m");
    expect(colored).toContain("\x1b[32m[PASS]\x1b[0m");
    expect(colored).toContain("\x1b[31m[FAIL]\x1b[0m");
    expect(colored).toContain("\x1b[33m[SKIP]\x1b[0m");
    const plain = formatTerminal(result, false);
    expect(plain).not.toContain("\x1b[");
    expect(formatTerminal(result)).toBe(plain);
  });

  it("groups checks by server and redacts findings", () => {
    const out = formatTerminal(result);
    expect(out).toContain("Servers found: 2");
    expect(out.indexOf("Server: alpha")).toBeLessThan(out.indexOf("Server: beta"));
    expect(out.match(/Server: alpha/g)).toHaveLength(1);
    expect(out).toContain("MCP009  MCP initialization failed");
    expect(out).not.toContain("abcdefghijklmnopqrstuvwxyz");
    expect(out).toContain("[REDACTED]");
    expect(out).toContain("1 issue(s) found");
  });

  it("exitCodeFor: errors fail, warnings only under strict", () => {
    const warning: CheckResult = {
      ...result,
      findings: [{ ...result.findings[0]!, severity: "warning" }],
    };
    expect(exitCodeFor(result)).toBe(1);
    expect(exitCodeFor(warning)).toBe(0);
    expect(exitCodeFor(warning, true)).toBe(1);
    expect(exitCodeFor({ ...result, findings: [] })).toBe(0);
    expect(exitCodeFor({ ...result, findings: [] }, true)).toBe(0);
  });
});

describe("checkConfig discovery", () => {
  const valid = JSON.stringify({ mcpServers: { a: { command: "node" } } });

  it("discovers each known location", async () => {
    for (const rel of [
      ".mcp.json",
      path.join(".cursor", "mcp.json"),
      path.join(".vscode", "mcp.json"),
      "opencode.json",
      "mcp.json",
    ]) {
      const dir = await tmpDir();
      await mkdir(path.dirname(path.join(dir, rel)), { recursive: true });
      await writeFile(path.join(dir, rel), valid);
      const r = await checkConfig({ cwd: dir, connect: false });
      expect(r.configFile, rel).toBe(rel);
      expect(r.servers, rel).toEqual(["a"]);
      expect(r.findings, rel).toEqual([]);
    }
  });

  it("prefers .mcp.json over later discovery candidates", async () => {
    const dir = await tmpDir();
    await writeFile(path.join(dir, "mcp.json"), '{"mcpServers":{"late":{"command":"node"}}}');
    await writeFile(path.join(dir, ".mcp.json"), '{"mcpServers":{"early":{"command":"node"}}}');
    const r = await checkConfig({ cwd: dir, connect: false });
    expect(r.configFile).toBe(".mcp.json");
    expect(r.servers).toEqual(["early"]);
  });

  it("explicit relative config path is resolved against cwd", async () => {
    const dir = await tmpDir();
    await mkdir(path.join(dir, "conf"));
    await writeFile(path.join(dir, "conf", "custom.json"), valid);
    const r = await checkConfig({
      cwd: dir,
      configPath: path.join("conf", "custom.json"),
      connect: false,
    });
    expect(r.configFile).toBe(path.join("conf", "custom.json"));
    expect(r.findings).toEqual([]);
  });
});

describe("checkConfig static validation branches", () => {
  it("invalid URL is MCP003 and the probe is skipped", async () => {
    const { dir, file } = await tmpConfig(
      JSON.stringify({ mcpServers: { a: { url: "not a url" } } }),
    );
    const r = await checkConfig({ cwd: dir, configPath: file });
    expect(r.findings.map((f) => f.code)).toEqual(["MCP003"]);
    expect(r.checks).toContainEqual({ server: "a", label: "URL valid", status: "fail" });
    expect(r.summary.skipped).toBe(2);
    expect(exitCodeFor(r)).toBe(1);
  });

  it("URL userinfo secrets never appear in the result", async () => {
    const { dir, file } = await tmpConfig(
      JSON.stringify({
        mcpServers: {
          a: { url: "http://alice:s3cr3tpass@127.0.0.1:9/mcp" },
          b: { url: "http://bobonly@127.0.0.1:9/mcp" },
          c: { url: "http://carol:p%40ssword@127.0.0.1:9/mcp" },
        },
      }),
    );
    const r = await checkConfig({ cwd: dir, configPath: file, connect: false });
    expect(r.findings.map((f) => f.code)).toEqual(["MCP011", "MCP011", "MCP011"]);
    const json = JSON.stringify(r);
    for (const secret of ["alice", "s3cr3tpass", "bobonly", "carol", "p@ssword", "p%40ssword"])
      expect(json).not.toContain(secret);
  });

  it("a secret value reused as a server name is scrubbed from output", async () => {
    const { dir, file } = await tmpConfig(
      JSON.stringify({
        mcpServers: { "topsecretvalue-123": { command: "node", env: { K: "topsecretvalue-123" } } },
      }),
    );
    const r = await checkConfig({ cwd: dir, configPath: file, connect: false });
    expect(r.servers).toEqual(["[REDACTED]"]);
    expect(JSON.stringify(r)).not.toContain("topsecretvalue-123");
    expect(formatTerminal(r)).not.toContain("topsecretvalue-123");
  });

  it("strict promotes warnings to errors; allowLocal silences MCP011", async () => {
    const sse = await tmpConfig(
      JSON.stringify({ mcpServers: { a: { type: "sse", url: "https://example.com/sse" } } }),
    );
    const relaxed = await checkConfig({ cwd: sse.dir, configPath: sse.file, connect: false });
    expect(relaxed.findings[0]?.severity).toBe("warning");
    const strict = await checkConfig({
      cwd: sse.dir,
      configPath: sse.file,
      connect: false,
      strict: true,
    });
    expect(strict.findings[0]?.severity).toBe("error");
    expect(exitCodeFor(strict)).toBe(1);

    const priv = await tmpConfig(
      JSON.stringify({ mcpServers: { a: { url: "http://192.168.1.10:8080/mcp" } } }),
    );
    const strictPriv = await checkConfig({
      cwd: priv.dir,
      configPath: priv.file,
      connect: false,
      strict: true,
    });
    expect(strictPriv.findings).toMatchObject([{ code: "MCP011", severity: "error" }]);
    const allowed = await checkConfig({
      cwd: priv.dir,
      configPath: priv.file,
      connect: false,
      allowLocal: true,
      strict: true,
    });
    expect(allowed.findings).toEqual([]);
    expect(allowed.checks).toContainEqual({ server: "a", label: "URL valid", status: "pass" });
  });

  it("missing env var referenced in several places is reported once", async () => {
    const { dir, file } = await tmpConfig(
      JSON.stringify({
        mcpServers: {
          a: {
            url: "https://example.com/${MISSING_SHARED}",
            headers: { Authorization: "Bearer ${MISSING_SHARED}", "X-Ok": "${PRESENT:-d}" },
          },
          b: { command: "node", args: ["${MISSING_SHARED}", "${ALSO_MISSING}"] },
        },
      }),
    );
    const r = await checkConfig({
      cwd: dir,
      configPath: file,
      connect: false,
      env: { PATH: process.env["PATH"] },
    });
    const missing = r.findings.filter((f) => f.code === "MCP006");
    expect(missing).toHaveLength(3);
    expect(missing.filter((f) => f.server === "a")).toHaveLength(1);
    expect(missing.filter((f) => f.server === "b")).toHaveLength(2);
  });

  it("mixed servers: summary counts and server order", async () => {
    const { dir, file } = await tmpConfig(
      JSON.stringify({
        mcpServers: {
          off: { disabled: true, command: "nope" },
          stdio: { command: "node" },
          priv: { url: "http://10.0.0.9/mcp" },
          broken: { args: [] },
        },
      }),
    );
    const r = await checkConfig({ cwd: dir, configPath: file, connect: false });
    expect(r.servers).toEqual(["off", "stdio", "priv", "broken"]);
    expect(r.findings.map((f) => f.code)).toEqual(["MCP004", "MCP011"]);
    expect(r.summary).toEqual({
      passed: 5,
      failed: 1,
      skipped: 7,
      // 3 enabled servers (one is disabled); --no-connect probes none of them.
      connectivity: { verified: 0, notVerified: 3 },
    });
    expect(exitCodeFor(r)).toBe(1);
  });

  it("empty server map fails the parse check", async () => {
    const { dir, file } = await tmpConfig('{"mcpServers":{}}');
    const r = await checkConfig({ cwd: dir, configPath: file, connect: false });
    expect(r.findings.map((f) => f.code)).toEqual(["MCP003"]);
    expect(r.checks).toEqual([{ label: "Configuration parsed", status: "fail" }]);
    expect(r.servers).toEqual([]);
  });
});

describe("checkConfig probing branches", () => {
  it("DNS failure at probe time is MCP009 with a failed init check", async () => {
    const resolvers: Record<string, () => Promise<string[]>> = {
      throws: async () => {
        throw new Error("ENOTFOUND");
      },
      empty: async () => [],
      malformed: async () => ["not-an-ip"],
    };
    for (const [name, resolveHost] of Object.entries(resolvers)) {
      const { dir, file } = await tmpConfig(
        JSON.stringify({ mcpServers: { a: { url: "https://mcp.example.com/mcp" } } }),
      );
      const r = await checkConfig({ cwd: dir, configPath: file, resolveHost, timeoutMs: 2000 });
      expect(
        r.findings.map((f) => f.code),
        name,
      ).toEqual(["MCP009"]);
      expect(r.findings[0]?.message, name).toContain("could not be resolved");
      expect(r.checks, name).toContainEqual({
        server: "a",
        label: "MCP initialization",
        status: "fail",
      });
      expect(r.checks, name).toContainEqual({
        server: "a",
        label: "Tools listed",
        status: "skip",
      });
      expect(exitCodeFor(r), name).toBe(1);
    }
  });

  it("HTTP error statuses are reported and expanded headers are sent", async () => {
    const seen: (string | undefined)[] = [];
    const server = createServer((req, res) => {
      seen.push(req.headers["authorization"]);
      res.writeHead(500, { "content-type": "text/plain" });
      res.end("internal error");
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    try {
      const address = server.address();
      if (!address || typeof address === "string") throw new Error("no address");
      const { dir, file } = await tmpConfig(
        JSON.stringify({
          mcpServers: {
            a: {
              url: `http://127.0.0.1:${address.port}/mcp`,
              headers: { Authorization: "Bearer ${HEADER_TOKEN}" },
            },
          },
        }),
      );
      const r = await checkConfig({
        cwd: dir,
        configPath: file,
        allowLocal: true,
        timeoutMs: 5000,
        env: { ...process.env, HEADER_TOKEN: "header-secret-123" },
      });
      expect(seen).toContain("Bearer header-secret-123");
      const finding = r.findings.find((f) => f.code === "MCP009");
      expect(finding?.message).toContain("HTTP 500");
      expect(JSON.stringify(r)).not.toContain("header-secret-123");
    } finally {
      server.close();
    }
  }, 15000);

  it("stdio server that exits immediately reports MCP009 with stderr detail", async () => {
    const { dir, file } = await tmpConfig(
      JSON.stringify({
        mcpServers: {
          a: {
            command: node,
            args: ["-e", "console.error('boom-detail-xyz'); process.exit(3)"],
          },
        },
      }),
    );
    const r = await checkConfig({ cwd: dir, configPath: file, timeoutMs: 5000 });
    expect(r.findings.map((f) => f.code)).toEqual(["MCP009"]);
    expect(r.findings[0]?.message).toContain("boom-detail-xyz");
    expect(r.summary.failed).toBe(1);
  }, 15000);

  it("stdio server with no stderr still reports MCP009", async () => {
    const { dir, file } = await tmpConfig(
      JSON.stringify({
        mcpServers: { a: { command: node, args: ["-e", "process.exit(3)"] } },
      }),
    );
    const r = await checkConfig({ cwd: dir, configPath: file, timeoutMs: 5000 });
    expect(r.findings.map((f) => f.code)).toEqual(["MCP009"]);
    expect(r.checks).toContainEqual({
      server: "a",
      label: "MCP initialization",
      status: "fail",
    });
  }, 15000);

  it("command and args expand env and host variables before probing", async () => {
    const { dir, file } = await tmpConfig(
      JSON.stringify({
        mcpServers: { fake: { command: "${NODE_BIN}", args: [fake, "ok"] } },
      }),
    );
    const r = await checkConfig({
      cwd: dir,
      configPath: file,
      timeoutMs: 5000,
      env: { ...process.env, NODE_BIN: node },
    });
    expect(r.findings).toEqual([]);
    expect(r.checks.some((c) => c.label.startsWith("Tools listed (1)"))).toBe(true);
  }, 15000);
});

describe("cli main branches", () => {
  const argv = (...args: string[]) => ["node", "mcp-wiring", ...args];

  async function capture(args: string[]) {
    const out: string[] = [];
    const err: string[] = [];
    vi.spyOn(console, "log").mockImplementation((...a: unknown[]) => out.push(a.join(" ")));
    vi.spyOn(console, "error").mockImplementation((...a: unknown[]) => err.push(a.join(" ")));
    const code = await main(argv(...args));
    return { code, out: out.join("\n"), err: err.join("\n") };
  }

  it("check without --config discovers the config in the working directory", async () => {
    const dir = await tmpDir();
    await writeFile(
      path.join(dir, ".mcp.json"),
      JSON.stringify({ mcpServers: { a: { command: "node" } } }),
    );
    const previous = process.cwd();
    process.chdir(dir);
    try {
      const r = await capture(["check", "--no-connect", "--format", "json"]);
      expect(r.code).toBe(0);
      const parsed = JSON.parse(r.out) as CheckResult;
      expect(parsed.configFile).toBe(".mcp.json");
      expect(parsed.servers).toEqual(["a"]);
    } finally {
      process.chdir(previous);
    }
  });

  it("check without --config in an empty directory exits 1 with MCP001", async () => {
    const dir = await tmpDir();
    const previous = process.cwd();
    process.chdir(dir);
    try {
      const r = await capture(["check", "--no-connect"]);
      expect(r.code).toBe(1);
      expect(r.out).toContain("MCP001");
      expect(r.out).toContain("(none found)");
    } finally {
      process.chdir(previous);
    }
  });

  it("terminal color follows TTY and NO_COLOR", async () => {
    const { file } = await tmpConfig(JSON.stringify({ mcpServers: { a: { command: "node" } } }));
    const stdout = process.stdout as { isTTY?: boolean };
    const previousTty = stdout.isTTY;
    const previousNoColor = process.env["NO_COLOR"];
    try {
      stdout.isTTY = true;
      delete process.env["NO_COLOR"];
      const colored = await capture(["check", "--config", file, "--no-connect"]);
      expect(colored.code).toBe(0);
      expect(colored.out).toContain("\x1b[32m[PASS]\x1b[0m");

      process.env["NO_COLOR"] = "1";
      const noColor = await capture(["check", "--config", file, "--no-connect"]);
      expect(noColor.out).not.toContain("\x1b[");

      delete process.env["NO_COLOR"];
      stdout.isTTY = false;
      const piped = await capture(["check", "--config", file, "--no-connect"]);
      expect(piped.out).not.toContain("\x1b[");
      expect(piped.out).toContain("[PASS]");
    } finally {
      stdout.isTTY = previousTty;
      if (previousNoColor === undefined) delete process.env["NO_COLOR"];
      else process.env["NO_COLOR"] = previousNoColor;
    }
  });

  it("--strict turns a warning config into exit 1, --allow-local into exit 0", async () => {
    const { file } = await tmpConfig(
      JSON.stringify({ mcpServers: { a: { url: "http://127.0.0.1:9/mcp" } } }),
    );
    const relaxed = await capture(["check", "--config", file, "--no-connect", "--format", "json"]);
    expect(relaxed.code).toBe(0);
    expect((JSON.parse(relaxed.out) as CheckResult).findings[0]?.severity).toBe("warning");

    const strict = await capture([
      "check",
      "--config",
      file,
      "--no-connect",
      "--format",
      "json",
      "--strict",
    ]);
    expect(strict.code).toBe(1);
    expect((JSON.parse(strict.out) as CheckResult).findings[0]?.severity).toBe("error");

    const allowed = await capture([
      "check",
      "--config",
      file,
      "--no-connect",
      "--format=json",
      "--allow-local",
      "--strict",
    ]);
    expect(allowed.code).toBe(0);
    expect((JSON.parse(allowed.out) as CheckResult).findings).toEqual([]);
  });

  it("explain is case-insensitive; usage errors exit 2", async () => {
    const lower = await capture(["explain", "mcp011"]);
    expect(lower.code).toBe(0);
    expect(lower.out).toContain("MCP011");
    expect(lower.out).toContain("Suggested fix:");
    expect((await capture(["explain", "MCP001", "extra"])).code).toBe(2);
    expect((await capture(["bogus-command"])).code).toBe(2);
    expect((await capture(["check", "--config"])).code).toBe(2);
    expect((await capture(["check", "extra-positional"])).code).toBe(2);
    expect((await capture(["check", "--help"])).code).toBe(0);
    expect((await capture(["help", "check"])).code).toBe(0);
    expect((await capture(["-V"])).code).toBe(0);
  });

  it("timeout and format validation edge cases", async () => {
    const { file } = await tmpConfig(JSON.stringify({ mcpServers: { a: { command: "node" } } }));
    expect((await capture(["check", "--timeout", "Infinity"])).code).toBe(2);
    expect((await capture(["check", "--timeout", "NaN"])).code).toBe(2);
    expect((await capture(["check", "--format", "JSON"])).code).toBe(2);
    expect((await capture(["check", "--format", ""])).code).toBe(2);
    const scientific = await capture([
      "check",
      "--config",
      file,
      "--no-connect",
      "--timeout",
      "1e3",
    ]);
    expect(scientific.code).toBe(0);
    const fractional = await capture(["check", "--config", file, "--no-connect", "--timeout=0.5"]);
    expect(fractional.code).toBe(0);
  });

  it("main preserves a pre-existing process.exitCode", async () => {
    const previous = process.exitCode;
    process.exitCode = 7;
    try {
      expect((await capture(["--version"])).code).toBe(0);
      expect(process.exitCode).toBe(7);
      expect((await capture(["explain", "MCP999"])).code).toBe(2);
      expect(process.exitCode).toBe(7);
    } finally {
      process.exitCode = previous;
    }
  });

  it("main with a truncated argv prints help and exits 2", async () => {
    const err: string[] = [];
    vi.spyOn(console, "error").mockImplementation((...a: unknown[]) => err.push(a.join(" ")));
    expect(await main(["node"])).toBe(2);
    expect(await main([])).toBe(2);
    expect(err.join("\n")).toContain("Usage:");
  });

  it("isEntryPoint is false for directories and other existing files", async () => {
    const dir = await tmpDir();
    expect(isEntryPoint(dir)).toBe(false);
    expect(isEntryPoint(node)).toBe(false);
    expect(isEntryPoint(path.join(here, "cli.test.ts"))).toBe(false);
  });
});
