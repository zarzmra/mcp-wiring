// Regression tests for the second security review (redaction gaps, orphaned
// servers after a signal, executable resolution). Every credential is fake.
import { existsSync } from "node:fs";
import { mkdir, mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  checkConfig,
  expandEnv,
  isPrivateHost,
  redactSecrets,
  resolveExecutable,
  validateHttpDestination,
} from "../src/index.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const fake = path.join(here, "fixtures", "fake-mcp-server.mjs");
const node = process.execPath;
const tempDir = () => mkdtemp(path.join(tmpdir(), "mcp-wiring-sec-"));

/** Probe a server that runs `script` and return the whole result as text. */
async function probe(
  script: string,
  extra: { args?: string[]; env?: Record<string, string> } = {},
  env: Record<string, string> = {},
): Promise<string> {
  const cwd = await tempDir();
  const server = {
    command: node,
    args: ["-e", script, "--", ...(extra.args ?? [])],
    env: extra.env ?? {},
  };
  await writeFile(path.join(cwd, "c.json"), JSON.stringify({ mcpServers: { a: server } }));
  const result = await checkConfig({
    cwd,
    configPath: "c.json",
    timeoutMs: 8000,
    env: { ...process.env, ...env },
  });
  expect(result.findings.map((f) => f.code)).toEqual(["MCP009"]);
  return JSON.stringify(result);
}
const echoArgs = "console.error('got', process.argv.slice(1).join(' ')); process.exit(1)";

describe("secret redaction", () => {
  it("redacts environment values that reach the server through args", async () => {
    const out = await probe(echoArgs, { args: ["${OPAQUE}"] }, { OPAQUE: "zq81opaquevalue" });
    expect(out).not.toContain("zq81opaquevalue");
    expect(out).toContain("[REDACTED]");
  });

  it("redacts a literal value that follows a credential flag", async () => {
    const out = await probe(echoArgs, { args: ["--api-key", "zq82literalvalue"] });
    expect(out).not.toContain("zq82literalvalue");
  });

  it("redacts the longest secret first when one is a prefix of another", () => {
    expect(redactSecrets("v abcdefghij", ["abcd", "abcdefghij"])).toBe("v [REDACTED]");
  });

  it("does not leak the end of a secret cut by the stderr cap", async () => {
    const out = await probe(
      "process.stderr.write('S' + process.env.B + 'x'.repeat(4086), () => process.exit(1))",
      { env: { B: "qwertyuiopasdfghjkl" } },
    );
    expect(out).not.toContain("asdfghjkl");
  });

  it("redacts every line of a multi-line secret", async () => {
    const out = await probe("console.error(process.env.PEM); process.exit(1)", {
      env: { PEM: "-----BEGIN KEY-----\nq1w2e3r4t5y6\nz9x8c7v6b5n4\n-----END KEY-----" },
    });
    expect(out).not.toContain("q1w2e3r4t5y6");
    expect(out).not.toContain("z9x8c7v6b5n4");
  });

  it("redacts a header credential echoed without its scheme", async () => {
    const cwd = await tempDir();
    await writeFile(
      path.join(cwd, "c.json"),
      JSON.stringify({
        mcpServers: {
          zq83bearervalue: {
            url: "https://example.com/mcp?key=zq84queryvalue",
            headers: { Authorization: "Bearer zq83bearervalue" },
          },
          zq84queryvalue: { command: "" },
        },
      }),
    );
    const out = JSON.stringify(await checkConfig({ cwd, configPath: "c.json", connect: false }));
    expect(out).not.toContain("zq83bearervalue");
    expect(out).not.toContain("zq84queryvalue");
  });
});

describe("interrupting a probe", () => {
  const waitFor = async (condition: () => boolean, ms = 8000) => {
    const end = Date.now() + ms;
    while (!condition() && Date.now() < end) await new Promise((r) => setTimeout(r, 25));
    return condition();
  };
  const alive = (pid: number) => {
    try {
      process.kill(pid, 0);
      return true;
    } catch {
      return false;
    }
  };
  async function hangingConfig() {
    const cwd = await tempDir();
    const pidFile = path.join(cwd, "pid");
    const server = { command: node, args: [fake, "spawn-hang", pidFile] };
    await writeFile(
      path.join(cwd, "c.json"),
      JSON.stringify({ mcpServers: { a: server, b: { command: node, args: [fake, "ok"] } } }),
    );
    return { cwd, pidFile };
  }

  it("an aborted signal stops the whole server tree and starts no other server", async () => {
    const { cwd, pidFile } = await hangingConfig();
    const controller = new AbortController();
    const pending = checkConfig({
      cwd,
      configPath: "c.json",
      timeoutMs: 60_000,
      signal: controller.signal,
    });
    expect(await waitFor(() => existsSync(pidFile))).toBe(true);
    controller.abort();
    const result = await pending;
    expect(result.summary.connectivity).toEqual({ verified: 0, notVerified: 2 });
    expect(result.notes.join(" ")).toContain("interrupted");
    const pid = Number(await readFile(pidFile, "utf8"));
    expect(await waitFor(() => !alive(pid))).toBe(true);
  }, 20_000);
});

describe("executable resolution", () => {
  it("does not accept a directory as an executable", async () => {
    const cwd = await tempDir();
    await mkdir(path.join(cwd, "tool"));
    expect(await resolveExecutable("./tool", {}, cwd)).toBeUndefined();
    expect(await resolveExecutable("tool", { PATH: cwd }, cwd)).toBeUndefined();
  });

  it("accepts a Windows command that already has its extension", async () => {
    const cwd = await tempDir();
    await writeFile(path.join(cwd, "tool.cmd"), "", { mode: 0o755 });
    const env = { PATH: cwd, PATHEXT: ".EXE;.CMD" };
    const expected = path.join(cwd, "tool.cmd");
    expect(await resolveExecutable("tool.cmd", env, cwd, "win32")).toBe(expected);
    expect(await resolveExecutable("tool", env, cwd, "win32")).toBe(expected);
    expect(await resolveExecutable("./tool", env, cwd, "win32")).toBe(expected);
  });

  it("expands ${userHome} from USERPROFILE when HOME is not set", () => {
    expect(expandEnv("${userHome}/x", { USERPROFILE: "C:\\Users\\me" })).toBe("C:\\Users\\me/x");
  });
});

// Policy (docs/SECURITY.md): an IPv6 address is public only inside 2000::/3,
// the one block IANA assigns global unicast addresses from, and only when no
// special-purpose entry says otherwise. Everything else is blocked, also the
// ranges nobody has assigned yet.
// https://www.iana.org/assignments/ipv6-address-space
// https://www.iana.org/assignments/iana-ipv6-special-registry
describe("IPv6 destination policy", () => {
  it.each([
    // Outside 2000::/3.
    ["fec0::1", "reserved, formerly site-local (RFC 3879)"],
    ["feff:ffff::1", "end of fec0::/10"],
    ["fe00::1", "reserved fe00::/9"],
    ["1fff:ffff::1", "just below 2000::/3"],
    ["4000::1", "just above 2000::/3"],
    ["5f00::1", "SRv6 SIDs"],
    ["200::1", "deprecated NSAP"],
    ["100:0:0:1::1", "dummy prefix (RFC 9780)"],
    ["::127.0.0.1", "IPv4-compatible"],
    ["::a00:1", "IPv4-compatible, hexadecimal"],
    ["::8.8.8.8", "IPv4-compatible is deprecated, whatever it embeds"],
    ["64:ff9b:1::808:808", "local-use NAT64"],
    // Special-purpose blocks inside 2000::/3.
    ["2001:1::4", "2001::/23 without a globally reachable entry"],
    ["2001:2::1", "benchmarking"],
    ["2001:1ff::1", "end of 2001::/23"],
    ["2001:20::1", "ORCHIDv2: identifiers, not locators"],
    ["3fff::1", "documentation (RFC 9637)"],
    ["3fff:fff::1", "end of 3fff::/20"],
    ["2002:a9fe:a9fe::", "6to4 of 169.254.169.254"],
    ["2606:4700::5efe:10.0.0.1", "ISATAP of a private address"],
    // Reserved by IANA (IPv6 Global Unicast Address Assignments).
    ["2d00::1", "2d00::/8"],
    ["2e00::1", "2e00::/7"],
    ["3000::1", "3000::/5"],
    ["3ffe::1", "3ffe::/16, returned 6bone space"],
    ["3fff:1000::1", "between 3fff::/20 and the end of 2000::/3"],
  ])("blocks %s (%s)", (host) => {
    expect(isPrivateHost(host)).toBe(true);
  });
  it.each([
    ["2000::1", "start of 2000::/3"],
    ["2001:200::1", "just after 2001::/23"],
    ["2001:4860:4860::8888", "public DNS"],
    ["2606:4700:4700::1111", "public DNS"],
    ["2001:1::1", "PCP anycast"],
    ["2001:3::1", "AMT"],
    ["2001:4:112::1", "AS112"],
    ["2001:30::1", "drone remote ID"],
    ["2620:4f:8000::1", "AS112 direct delegation"],
    ["2c0f:fb50:4002::1", "AFRINIC, the last block that IANA has assigned"],
    ["2606:4700::5efe:808:808", "ISATAP of a public address"],
    ["::ffff:8.8.8.8", "IPv4-mapped public"],
    ["64:ff9b::808:808", "NAT64 of a public address"],
    ["2002:808:808::", "6to4 of a public address"],
  ])("allows %s (%s)", (host) => {
    expect(isPrivateHost(host)).toBe(false);
  });
  it("blocks a hostname that resolves to fec0::/10", async () => {
    const verdict = await validateHttpDestination(new URL("https://example.com/mcp"), {
      resolveHost: async () => ["2606:4700:4700::1111", "fec0::1"],
    });
    expect(verdict).toMatchObject({ ok: false, reason: "private-dns" });
  });
});

describe("secrets echoed in another encoding", () => {
  it("redacts URL-encoded, JSON-escaped and decoded Basic values", async () => {
    const out = await probe(
      "const v = process.env.V; console.error(encodeURIComponent(v), JSON.stringify(v), Buffer.from(v).toString('base64')); process.exit(1)",
      { env: { V: 'zq85/va"lue+end' } },
    );
    expect(out).not.toContain("zq85");
    expect(out).not.toMatch(/lue(\+|%2B)end/);
    expect(out).not.toContain(Buffer.from('zq85/va"lue+end').toString("base64"));
  });
  it("redacts the password inside a Basic header and a raw encoded query value", async () => {
    const cwd = await tempDir();
    const basic = Buffer.from("user:zq86basicpass").toString("base64");
    await writeFile(
      path.join(cwd, "c.json"),
      JSON.stringify({
        mcpServers: {
          zq86basicpass: {
            url: "https://example.com/mcp?token=zq87%2Fraw",
            headers: { Authorization: `Basic ${basic}` },
          },
          "zq87%2Fraw": { command: "" },
        },
      }),
    );
    const out = JSON.stringify(await checkConfig({ cwd, configPath: "c.json", connect: false }));
    expect(out).not.toContain("zq86basicpass");
    expect(out).not.toContain("zq87");
  });
  it("redacts a secret whose character is split between stderr chunks", async () => {
    const out = await probe(
      "const b = Buffer.from('v ' + process.env.V + '\\n'); const i = b.indexOf(0xc3) + 1; process.stderr.write(b.subarray(0, i)); setTimeout(() => process.stderr.write(b.subarray(i), () => process.exit(1)), 150)",
      { env: { V: "contraseñasecreta" } },
    );
    expect(out).not.toContain("contrase");
    expect(out).not.toContain("asecreta");
  });
});

describe("a server that exits cleanly", () => {
  // Windows: taskkill needs the parent alive, so this case is a known limit
  // there (docs/SECURITY.md).
  it.skipIf(process.platform === "win32")(
    "does not leave the processes it started running",
    async () => {
      const cwd = await tempDir();
      const pidFile = path.join(cwd, "pid");
      // Answers MCP, starts a detached-stdio child and exits when stdin closes.
      const script = `
      const child = require("node:child_process").spawn(process.execPath, ["-e", "process.on('SIGTERM', () => {}); setInterval(() => {}, 1000)"], { stdio: "ignore" });
      require("node:fs").writeFileSync(${JSON.stringify(pidFile)}, String(child.pid));
      require("node:readline").createInterface({ input: process.stdin }).on("line", (line) => {
        const m = JSON.parse(line);
        if (m.id === undefined) return;
        const result = m.method === "initialize"
          ? { protocolVersion: m.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: "x", version: "1" } }
          : { tools: [] };
        console.log(JSON.stringify({ jsonrpc: "2.0", id: m.id, result }));
      }).on("close", () => process.exit(0));`;
      await writeFile(path.join(cwd, "server.cjs"), script);
      await writeFile(
        path.join(cwd, "c.json"),
        JSON.stringify({ mcpServers: { a: { command: node, args: ["server.cjs"] } } }),
      );
      const result = await checkConfig({ cwd, configPath: "c.json", timeoutMs: 8000 });
      expect(result.summary.connectivity.verified).toBe(1);
      const pid = Number(await readFile(pidFile, "utf8"));
      const alive = () => {
        try {
          process.kill(pid, 0);
          return true;
        } catch {
          return false;
        }
      };
      const end = Date.now() + 5000;
      while (alive() && Date.now() < end) await new Promise((r) => setTimeout(r, 50));
      expect(alive()).toBe(false);
    },
    20_000,
  );
});
