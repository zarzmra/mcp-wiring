// Regression tests for the 2026-12-21 adversarial audit findings.
// Each test reproduces one original failure mode; see
// bloqueantes-antes-de-publicar.md in the audit report.
import { spawn, execFile } from "node:child_process";
import { chmod, mkdtemp, readFile, symlink, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import {
  checkConfig,
  envRefs,
  exitCodeFor,
  expandEnv,
  formatTerminal,
  isPrivateHost,
  redact,
  redactSecrets,
  validateHttpDestination,
} from "../src/index.js";
import { isEntryPoint, main } from "../src/cli.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.join(here, "..");
const fake = path.join(here, "fixtures", "fake-mcp-server.mjs");
const node = process.execPath;

async function tmpConfig(
  content: string,
  name = ".mcp.json",
): Promise<{ dir: string; file: string }> {
  const dir = await mkdtemp(path.join(tmpdir(), "mcp-wiring-"));
  const file = path.join(dir, name);
  await writeFile(file, content);
  return { dir, file };
}
const stdioConfig = (mode: string, extra: Record<string, unknown> = {}) =>
  JSON.stringify({ mcpServers: { fake: { command: node, args: [fake, mode], ...extra } } });

interface RunResult {
  code: number | null;
  stdout: string;
  stderr: string;
}
function run(cmd: string, args: string[], cwd?: string): Promise<RunResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { cwd, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d: Buffer) => (stdout += d.toString()));
    child.stderr.on("data", (d: Buffer) => (stderr += d.toString()));
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, stdout, stderr }));
  });
}

let binLink = "";
let binEntry = "";
/**
 * Invoke the package's explicit npm wrapper. On Windows, execute the
 * wrapper with Node because creating a .cmd shim is npm's responsibility
 * and the POSIX symlink test is not portable there.
 */
function runBin(args: string[], cwd?: string): Promise<RunResult> {
  return process.platform === "win32"
    ? run(node, [binEntry, ...args], cwd)
    : run(binLink, args, cwd);
}
beforeAll(async () => {
  // Build dist/ the same way prepack does, then expose it through a symlink
  // named like the installed bin, exactly as npm/pnpm install it.
  await new Promise<void>((resolve, reject) => {
    execFile(
      node,
      [path.join(repoRoot, "node_modules", "typescript", "bin", "tsc"), "-p", "tsconfig.json"],
      { cwd: repoRoot },
      (err) => (err ? reject(err) : resolve()),
    );
  });
  binEntry = path.join(repoRoot, "bin", "mcp-wiring.js");
  await chmod(binEntry, 0o755);
  if (process.platform !== "win32") {
    const dir = await mkdtemp(path.join(tmpdir(), "mcp-wiring-bin-"));
    binLink = path.join(dir, "mcp-wiring");
    await symlink(binEntry, binLink);
  }
}, 60000);

describe("installed bin via symlink (audit: bin was a silent no-op)", () => {
  // Windows: npm bins are .cmd shims and file symlinks need privilege;
  // the entry-point logic is covered platform-independently via main().
  it.skipIf(process.platform === "win32")(
    "--version and --help produce output and exit 0 through the symlink",
    async () => {
      const version = await run(binLink, ["--version"]);
      expect(version.code).toBe(0);
      expect(version.stdout).toContain("0.1.1");
      const help = await run(binLink, ["--help"]);
      expect(help.code).toBe(0);
      expect(help.stdout).toContain("check");
      // Also via `node <symlink>`, where argv[1] is the symlink path.
      const viaNode = await run(node, [binLink, "--version"]);
      expect(viaNode.code).toBe(0);
      expect(viaNode.stdout).toContain("0.1.1");
    },
    30000,
  );
  it("isEntryPoint is false for other files and unknown paths", () => {
    expect(isEntryPoint(path.join(repoRoot, "src", "index.ts"))).toBe(false);
    expect(isEntryPoint("/definitely/not/here.js")).toBe(false);
    expect(isEntryPoint(undefined)).toBe(false);
  });
});

describe("Commander usage errors exit 2 (audit: they exited 1)", () => {
  // Windows: npm bins are .cmd shims and file symlinks need privilege;
  // the entry-point logic is covered platform-independently via main().
  it.skipIf(process.platform === "win32")(
    "bin: unknown option, unknown command, missing argument, missing option value, no args",
    async () => {
      for (const args of [
        ["--bogus"],
        ["bogus-command"],
        ["explain"],
        ["check", "--config"],
        ["check", "--bogus"],
        ["check", "extra-positional"],
        [],
      ]) {
        const r = await run(binLink, args);
        expect(r.code, `args: ${args.join(" ") || "(none)"}`).toBe(2);
        expect(r.stderr.length).toBeGreaterThan(0);
      }
    },
    30000,
  );
  it("main(): help/version exit 0, usage errors exit 2", async () => {
    const silence = async (fn: () => Promise<number>): Promise<number> => {
      const out = process.stdout.write.bind(process.stdout);
      const err = process.stderr.write.bind(process.stderr);
      const log = console.log;
      const error = console.error;
      process.stdout.write = (() => true) as typeof process.stdout.write;
      process.stderr.write = (() => true) as typeof process.stderr.write;
      console.log = () => {};
      console.error = () => {};
      try {
        return await fn();
      } finally {
        process.stdout.write = out;
        process.stderr.write = err;
        console.log = log;
        console.error = error;
      }
    };
    expect(await silence(() => main(["node", "cli", "--help"]))).toBe(0);
    expect(await silence(() => main(["node", "cli", "--version"]))).toBe(0);
    expect(await silence(() => main(["node", "cli", "--bogus"]))).toBe(2);
    expect(await silence(() => main(["node", "cli", "explain"]))).toBe(2);
    expect(await silence(() => main(["node", "cli", "explain", "MCP999"]))).toBe(2);
    expect(await silence(() => main(["node", "cli", "check", "--format", "yaml"]))).toBe(2);
    expect(await silence(() => main(["node", "cli", "check", "--timeout", "abc"]))).toBe(2);
    expect(await silence(() => main(["node", "cli", "check", "--timeout", "-5"]))).toBe(2);
    expect(await silence(() => main(["node", "cli"]))).toBe(2);
  });
});

describe("packaging (audit: no prepack, scoped without public access)", () => {
  it("package.json declares prepack build and publishConfig.access=public", async () => {
    const pkg = JSON.parse(await readFile(path.join(repoRoot, "package.json"), "utf8")) as {
      scripts: Record<string, string>;
      publishConfig?: { access?: string };
      bin: Record<string, string>;
    };
    expect(pkg.scripts["prepack"]).toContain("tsc");
    expect(pkg.publishConfig?.access).toBe("public");
    expect(pkg.bin["mcp-wiring"]).toBe("bin/mcp-wiring.js");
  });
  it("npm pack --dry-run tarball contains dist/cli.js and no tests", async () => {
    // `npm` is npm.cmd on Windows and cannot spawn without a shell; run
    // npm's own JS entry with Node instead (fixed argv, no shell).
    const nodeDir = path.dirname(node);
    const npmCli = [
      path.join(nodeDir, "node_modules", "npm", "bin", "npm-cli.js"),
      path.join(nodeDir, "..", "lib", "node_modules", "npm", "bin", "npm-cli.js"),
    ].find((candidate) => existsSync(candidate));
    if (process.platform === "win32") {
      expect(npmCli, "npm-cli.js next to the Node binary").toBeTruthy();
    }
    const r = npmCli
      ? await run(node, [npmCli, "pack", "--dry-run", "--json"], repoRoot)
      : await run("npm", ["pack", "--dry-run", "--json"], repoRoot);
    expect(r.code).toBe(0);
    const parsed = JSON.parse(r.stdout) as { files: { path: string }[] }[];
    const files = (parsed[0]?.files ?? []).map((f) => f.path);
    expect(files).toContain("bin/mcp-wiring.js");
    expect(files).toContain("dist/cli.js");
    expect(files).toContain("dist/index.js");
    expect(files.some((f) => f.startsWith("tests/"))).toBe(false);
  }, 60000);
});

describe("SSRF: isPrivateHost completeness (audit: metadata/mapped/localhost bypasses)", () => {
  it("blocks private, loopback, link-local, mapped and local names", () => {
    for (const h of [
      "169.254.169.254",
      "169.254.1.1",
      "::ffff:127.0.0.1",
      "::ffff:7f00:1",
      "::ffff:169.254.169.254",
      "foo.localhost",
      "localhost.",
      "localhost",
      "sub.box.local",
      "service.internal",
      "fe80::1",
      "fe9a::1",
      "febf::ffff",
      "fe80::1%eth0",
      "100.64.0.1",
      "100.127.255.255",
      "0.0.0.0",
      "10.0.0.5",
      "172.31.0.1",
      "192.168.1.1",
      "192.0.2.1",
      "198.18.0.1",
      "224.0.0.1",
      "255.255.255.255",
      "::",
      "::1",
      "[::1]",
      "fc00::1",
      "fd12:3456::1",
      "ff02::1",
      "64:ff9b::a9fe:a9fe",
      "2002:7f00:1::",
      "2130706433",
    ])
      expect(isPrivateHost(h), h).toBe(true);
  });
  it("does not flag public hosts by prefix (fc.example.com false positive)", () => {
    for (const h of [
      "fc.example.com",
      "fd.example.com",
      "fe80.example.com",
      "example.com",
      "8.8.8.8",
      "100.63.0.1",
      "100.128.0.1",
      "169.253.0.1",
      "172.32.0.1",
      "2606:4700:4700::1111",
      "::ffff:8.8.8.8",
      "2002:0808:0808::",
    ])
      expect(isPrivateHost(h), h).toBe(false);
  });
  it("DNS answers are validated with an injectable resolver", async () => {
    const url = new URL("http://rebind.example.com/mcp");
    await expect(
      validateHttpDestination(url, { resolveHost: async () => ["169.254.169.254"] }),
    ).resolves.toMatchObject({ ok: false, reason: "private-dns" });
    await expect(
      validateHttpDestination(url, {
        resolveHost: async () => ["93.184.216.34", "127.0.0.1"],
      }),
    ).resolves.toMatchObject({ ok: false, reason: "private-dns" });
    await expect(
      validateHttpDestination(url, { resolveHost: async () => ["93.184.216.34"] }),
    ).resolves.toEqual({ ok: true });
    await expect(
      validateHttpDestination(url, {
        resolveHost: async () => {
          throw new Error("ENOTFOUND");
        },
      }),
    ).resolves.toMatchObject({ ok: false, reason: "dns-failed" });
    // Fail closed (ChatGPT audit): empty or malformed DNS answers are
    // rejections, never "safe by default".
    await expect(
      validateHttpDestination(url, { resolveHost: async () => [] }),
    ).resolves.toMatchObject({ ok: false, reason: "dns-failed" });
    await expect(
      validateHttpDestination(url, { resolveHost: async () => ["not-an-ip"] }),
    ).resolves.toMatchObject({ ok: false, reason: "dns-failed" });
    await expect(
      validateHttpDestination(url, {
        resolveHost: async () => ["93.184.216.34", "999.999.999.999"],
      }),
    ).resolves.toMatchObject({ ok: false, reason: "dns-failed" });
    await expect(
      validateHttpDestination(url, { resolveHost: async () => ["::ffff:127.0.0.1"] }),
    ).resolves.toMatchObject({ ok: false, reason: "private-dns" });
    // allowLocal and public IP literals never resolve.
    let calls = 0;
    const counting = async () => {
      calls += 1;
      return ["127.0.0.1"];
    };
    await expect(
      validateHttpDestination(url, { allowLocal: true, resolveHost: counting }),
    ).resolves.toEqual({ ok: true });
    await expect(
      validateHttpDestination(new URL("http://8.8.8.8/mcp"), { resolveHost: counting }),
    ).resolves.toEqual({ ok: true });
    expect(calls).toBe(0);
  });
  it("checkConfig blocks a hostname resolving to metadata, without connecting", async () => {
    const { dir, file } = await tmpConfig(
      JSON.stringify({ mcpServers: { a: { url: "http://rebind.example.com/mcp" } } }),
    );
    const r = await checkConfig({
      cwd: dir,
      configPath: file,
      resolveHost: async () => ["169.254.169.254"],
    });
    expect(r.findings.map((f) => f.code)).toContain("MCP011");
    expect(r.findings[0]?.message).toContain("169.254.169.254");
    expect(r.summary.skipped).toBe(2);
  });
  it("--no-connect still flags a private literal destination, with no DNS lookup", async () => {
    const { dir, file } = await tmpConfig(
      JSON.stringify({ mcpServers: { a: { url: "http://169.254.169.254/mcp" } } }),
    );
    let calls = 0;
    const r = await checkConfig({
      cwd: dir,
      configPath: file,
      connect: false,
      resolveHost: async () => {
        calls += 1;
        return [];
      },
    });
    expect(r.findings.map((f) => f.code)).toContain("MCP011");
    expect(calls).toBe(0);
  });
});

describe("secret redaction (audit: Basic/JWT/URL creds/MY_CREDENTIAL survived)", () => {
  it("redacts every credential shape", () => {
    const cases: [string, string][] = [
      ["Authorization: Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA=="],
      ["token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart", "eyJhbGciOiJIUzI1NiJ9"],
      ["fetch https://alice:s3cr3tpass@example.com/mcp", "s3cr3tpass"],
      ["MY_CREDENTIAL=hunter2hunter2", "hunter2hunter2"],
      ['"password": "correct horse battery"', "correct horse"],
      ["client_secret: abcdefghijklmnop", "abcdefghijklmnop"],
      ["apiKey=abcdefghijklmnop", "abcdefghijklmnop"],
      ["key AKIAIOSFODNN7EXAMPLE here", "AKIAIOSFODNN7EXAMPLE"],
      ["key sk_live_abcdefghijklmnop here", "sk_live_abcdefghijklmnop"],
      ["Authorization: Bearer abcdefghijklmnopqrstuvwxyz", "abcdefghijklmnopqrstuvwxyz"],
    ];
    for (const [input, secret] of cases) {
      expect(redact(input), input).not.toContain(secret);
      expect(redact(input), input).toContain("[REDACTED]");
    }
    expect(redact("author=zarzmra")).toContain("zarzmra");
    expect(redactSecrets("value is configured-secret-123 ok", ["configured-secret-123"])).toBe(
      "value is [REDACTED] ok",
    );
  });
  it("server stderr secrets never reach JSON or terminal output", async () => {
    const { dir, file } = await tmpConfig(
      stdioConfig("leak", { env: { FAKE_API_KEY: "configured-secret-value-123" } }),
    );
    const r = await checkConfig({ cwd: dir, configPath: file, timeoutMs: 5000 });
    expect(r.findings.map((f) => f.code)).toContain("MCP009");
    for (const output of [JSON.stringify(r), formatTerminal(r)]) {
      for (const secret of [
        "dXNlcjpwYXNzd29yZA==",
        "eyJhbGciOiJIUzI1NiJ9",
        "s3cr3tpass",
        "hunter2hunter2",
        "configured-secret-value-123",
        "abcdefghijklmnopqrstuvwxyz0123456789",
      ])
        expect(output).not.toContain(secret);
      expect(output).toContain("[REDACTED]");
    }
  });
});

describe("clean JSON stdout (audit: SDK warning contaminated --format json)", () => {
  it("server without tools capability is skipped, not an error", async () => {
    const { dir, file } = await tmpConfig(stdioConfig("no-tools"));
    const r = await checkConfig({ cwd: dir, configPath: file, timeoutMs: 5000 });
    expect(r.findings).toEqual([]);
    expect(
      r.checks.some((c) => c.status === "skip" && c.label.includes("does not advertise")),
    ).toBe(true);
    expect(exitCodeFor(r)).toBe(0);
  });
  // Windows: npm bins are .cmd shims and file symlinks need privilege;
  // the entry-point logic is covered platform-independently via main().
  it.skipIf(process.platform === "win32")(
    "bin --format json stdout parses as JSON for a no-tools server",
    async () => {
      const { dir, file } = await tmpConfig(stdioConfig("no-tools"));
      const r = await run(binLink, ["check", "--config", file, "--format", "json"], dir);
      expect(r.code).toBe(0);
      const parsed = JSON.parse(r.stdout) as { tool: string; findings: unknown[] };
      expect(parsed.tool).toBe("mcp-wiring");
      expect(parsed.findings).toEqual([]);
    },
    30000,
  );
});

describe("cleanup (audit: grandchild survived, timeout stretched ~4s)", () => {
  it("kills the whole process tree and bounds total time", async () => {
    const dir = await mkdtemp(path.join(tmpdir(), "mcp-wiring-"));
    const pidFile = path.join(dir, "grandchild.pid");
    const file = path.join(dir, ".mcp.json");
    await writeFile(
      file,
      JSON.stringify({
        mcpServers: { fake: { command: node, args: [fake, "spawn-hang", pidFile] } },
      }),
    );
    const started = Date.now();
    const r = await checkConfig({ cwd: dir, configPath: file, timeoutMs: 800 });
    const elapsed = Date.now() - started;
    expect(r.findings.map((f) => f.code)).toContain("MCP008");
    expect(elapsed).toBeLessThan(2600); // timeout + bounded cleanup, not +4s
    const grandchildPid = Number(await readFile(pidFile, "utf8"));
    expect(Number.isInteger(grandchildPid)).toBe(true);
    try {
      const deadline = Date.now() + 2000;
      let alive = true;
      while (Date.now() < deadline) {
        try {
          process.kill(grandchildPid, 0);
          await new Promise((res) => setTimeout(res, 50));
        } catch {
          alive = false;
          break;
        }
      }
      expect(alive).toBe(false);
    } finally {
      try {
        process.kill(grandchildPid, "SIGKILL");
      } catch {
        // already dead: the expected outcome
      }
    }
  }, 15000);
});

describe("config path handling (audit: directory stack trace, FIFO hang, parent symlink)", () => {
  it("--config <directory> is a clean diagnostic, no stack trace", async () => {
    const { dir } = await tmpConfig("{}");
    const r = await checkConfig({ cwd: dir, configPath: "." });
    expect(r.findings[0]?.code).toBe("MCP001");
    expect(r.findings[0]?.message).toContain("directory");
    expect(exitCodeFor(r)).toBe(1);
    const cli = await runBin(["check", "--config", dir, "--format", "json"], dir);
    expect(cli.code).toBe(1);
    expect(cli.stderr).not.toContain("EISDIR");
    expect(() => JSON.parse(cli.stdout)).not.toThrow();
  }, 30000);
  it.skipIf(process.platform === "win32")("FIFO config is rejected without hanging", async () => {
    const dir = await mkdtemp(path.join(tmpdir(), "mcp-wiring-"));
    const fifo = path.join(dir, ".mcp.json");
    await new Promise<void>((resolve, reject) => {
      execFile("mkfifo", [fifo], (err) => (err ? reject(err) : resolve()));
    });
    const r = await checkConfig({ cwd: dir, configPath: fifo });
    expect(r.findings[0]?.code).toBe("MCP001");
    expect(r.findings[0]?.message).toContain("FIFO");
  });
  it("symlinked parent directory escaping cwd: MCP011, fatal under --strict", async () => {
    const outside = await tmpConfig(stdioConfig("ok"));
    const dir = await mkdtemp(path.join(tmpdir(), "mcp-wiring-"));
    await symlink(outside.dir, path.join(dir, "link"), "dir");
    const strict = await checkConfig({
      cwd: dir,
      configPath: path.join("link", ".mcp.json"),
      strict: true,
      connect: false,
    });
    expect(strict.findings.map((f) => f.code)).toContain("MCP011");
    expect(strict.summary.failed).toBe(1);
    const relaxed = await checkConfig({
      cwd: dir,
      configPath: path.join("link", ".mcp.json"),
      connect: false,
    });
    expect(relaxed.findings.map((f) => f.code)).toContain("MCP011");
    expect(relaxed.servers).toEqual(["fake"]);
    // An explicitly passed absolute path outside cwd is the user's choice.
    const explicit = await checkConfig({ cwd: dir, configPath: outside.file, connect: false });
    expect(explicit.findings.map((f) => f.code)).not.toContain("MCP011");
  });
});

describe("transport and host variables (audit: sse probed, workspaceFolder false MCP006)", () => {
  it('type:"sse" is diagnosed explicitly and never probed', async () => {
    const { dir, file } = await tmpConfig(
      JSON.stringify({ mcpServers: { a: { type: "sse", url: "http://127.0.0.1:9/mcp" } } }),
    );
    const r = await checkConfig({ cwd: dir, configPath: file, allowLocal: true, timeoutMs: 1000 });
    expect(r.findings).toHaveLength(1);
    expect(r.findings[0]?.code).toBe("MCP012");
    expect(r.findings[0]?.severity).toBe("warning");
    expect(r.findings[0]?.message).toContain("SSE");
    expect(r.summary.skipped).toBe(2);
    expect(exitCodeFor(r)).toBe(0);
    expect(exitCodeFor(r, true)).toBe(1);
  });
  it("unknown transport type is MCP003 and not probed", async () => {
    const { dir, file } = await tmpConfig(
      JSON.stringify({ mcpServers: { a: { type: "websocket", url: "https://example.com/mcp" } } }),
    );
    const r = await checkConfig({ cwd: dir, configPath: file, connect: false });
    expect(r.findings.map((f) => f.code)).toContain("MCP003");
  });
  it("${workspaceFolder} and host variables are not MCP006; ${env:...} still is", async () => {
    expect(envRefs("${workspaceFolder}")).toEqual([
      { name: "workspaceFolder", hasDefault: false, host: true },
    ]);
    expect(envRefs("${env:workspaceFolder}")[0]?.host).toBeUndefined();
    expect(expandEnv("${workspaceFolder}/s.js", {}, "/home/u/proj")).toBe("/home/u/proj/s.js");
    expect(expandEnv("${workspaceFolderBasename}", {}, "/home/u/proj")).toBe("proj");
    const { dir, file } = await tmpConfig(
      JSON.stringify({
        mcpServers: {
          fake: {
            command: node,
            args: [fake, "ok", "${workspaceFolder}", "${file}"],
            env: { HOME_DIR: "${userHome}" },
          },
        },
      }),
    );
    const r = await checkConfig({ cwd: dir, configPath: file, timeoutMs: 5000 });
    expect(r.findings).toEqual([]);
    const missing = await tmpConfig(
      JSON.stringify({
        mcpServers: { a: { command: node, args: [fake], env: { X: "${env:workspaceFolder}" } } },
      }),
    );
    const r2 = await checkConfig({
      cwd: missing.dir,
      configPath: missing.file,
      env: { PATH: process.env["PATH"] },
      connect: false,
    });
    expect(r2.findings.map((f) => f.code)).toContain("MCP006");
  });
});

describe("disabled servers and HTTP status (audit: disabled error failed, 401 had no status)", () => {
  it("disabled server with broken entry is skipped and does not fail", async () => {
    const { dir, file } = await tmpConfig(
      JSON.stringify({
        mcpServers: {
          a: { disabled: true, args: "not-an-array", env: { K: "${MISSING_XYZ}" } },
          b: { enabled: false, type: "http" },
        },
      }),
    );
    const r = await checkConfig({ cwd: dir, configPath: file });
    expect(r.findings).toEqual([]);
    expect(r.summary.skipped).toBe(2);
    expect(exitCodeFor(r)).toBe(0);
  });
  it("HTTP 401 diagnostic includes the status and redacts the error body", async () => {
    const server = createServer((_req, res) => {
      res.writeHead(401, { "content-type": "text/plain" });
      res.end("unauthorized MY_CREDENTIAL=hunter2hunter2 Bearer abcdefghij0123456789");
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    try {
      const address = server.address();
      if (!address || typeof address === "string") throw new Error("no address");
      const { dir, file } = await tmpConfig(
        JSON.stringify({
          mcpServers: { a: { url: `http://127.0.0.1:${address.port}/mcp` } },
        }),
      );
      const r = await checkConfig({
        cwd: dir,
        configPath: file,
        allowLocal: true,
        timeoutMs: 5000,
      });
      const finding = r.findings.find((f) => f.code === "MCP009");
      expect(finding?.message).toContain("401");
      expect(JSON.stringify(r)).not.toContain("hunter2hunter2");
      expect(JSON.stringify(r)).not.toContain("abcdefghij0123456789");
    } finally {
      server.close();
    }
  }, 15000);
});

describe("HTTP redirects are not followed to private destinations", () => {
  it("302 to the metadata address is an initialization error, not a connection", async () => {
    const server = createServer((_req, res) => {
      res.writeHead(302, { location: "http://169.254.169.254/latest/meta-data/" });
      res.end();
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    try {
      const address = server.address();
      if (!address || typeof address === "string") throw new Error("no address");
      const { dir, file } = await tmpConfig(
        JSON.stringify({ mcpServers: { a: { url: `http://127.0.0.1:${address.port}/mcp` } } }),
      );
      const started = Date.now();
      const r = await checkConfig({
        cwd: dir,
        configPath: file,
        allowLocal: true,
        timeoutMs: 5000,
      });
      expect(Date.now() - started).toBeLessThan(5000);
      expect(r.findings.map((f) => f.code)).toContain("MCP009");
    } finally {
      server.close();
    }
  }, 15000);
});

describe("examples (audit: valid-config needed network via npx)", () => {
  it("examples/valid-config.json probes a local server with no network", async () => {
    const r = await checkConfig({
      cwd: repoRoot,
      configPath: path.join("examples", "valid-config.json"),
      timeoutMs: 5000,
    });
    expect(r.findings).toEqual([]);
    expect(r.servers).toEqual(["local-example"]);
  });
  it("example config does not use npx or a remote package", async () => {
    const text = await readFile(path.join(repoRoot, "examples", "valid-config.json"), "utf8");
    expect(text).not.toContain("npx");
  });
});

describe("signals (audit: an interrupted CLI orphaned the probed server)", () => {
  const alive = (pid: number) => {
    try {
      process.kill(pid, 0);
      return true;
    } catch {
      return false;
    }
  };
  const waitFor = async (condition: () => boolean) => {
    const end = Date.now() + 8000;
    while (!condition() && Date.now() < end) await new Promise((r) => setTimeout(r, 25));
    return condition();
  };
  // Windows has no catchable SIGTERM: process.kill() ends the CLI at once.
  // The abort path itself is covered on every platform in
  // security-regressions.test.ts.
  it.skipIf(process.platform === "win32").each([
    ["SIGTERM", 143],
    ["SIGINT", 130],
  ] as const)(
    "%s exits with %i and stops the whole server tree",
    async (signal, code) => {
      const dir = await mkdtemp(path.join(tmpdir(), "mcp-wiring-signal-"));
      const pidFile = path.join(dir, "pid");
      await writeFile(
        path.join(dir, "c.json"),
        JSON.stringify({
          mcpServers: { a: { command: node, args: [fake, "spawn-hang", pidFile] } },
        }),
      );
      const child = spawn(node, [binEntry, "check", "--config", "c.json", "--timeout", "60000"], {
        cwd: dir,
        stdio: "ignore",
      });
      const exit = new Promise<number | null>((resolve) => child.on("exit", (c) => resolve(c)));
      const pidWritten = async () => {
        for (let i = 0; i < 320; i++) {
          const text = await readFile(pidFile, "utf8").catch(() => "");
          if (text) return Number(text);
          await new Promise((r) => setTimeout(r, 25));
        }
        return 0;
      };
      const pid = await pidWritten();
      expect(pid).toBeGreaterThan(0);
      child.kill(signal);
      expect(await exit).toBe(code);
      expect(await waitFor(() => !alive(pid))).toBe(true);
    },
    30_000,
  );

  it.skipIf(process.platform === "win32")(
    "a second signal during the cleanup kills the tree instead of orphaning it",
    async () => {
      const dir = await mkdtemp(path.join(tmpdir(), "mcp-wiring-signal-"));
      const pidFile = path.join(dir, "pid");
      const ignore = "process.on('SIGTERM', () => {}); process.on('SIGINT', () => {});";
      const script = `${ignore}
        const c = require("node:child_process").spawn(process.execPath, ["-e", "${ignore} setInterval(() => {}, 1000)"], { stdio: "ignore" });
        require("node:fs").writeFileSync(${JSON.stringify(pidFile)}, process.pid + " " + c.pid);
        setInterval(() => {}, 1000);`;
      await writeFile(path.join(dir, "s.cjs"), script);
      await writeFile(
        path.join(dir, "c.json"),
        JSON.stringify({ mcpServers: { a: { command: node, args: ["s.cjs"] } } }),
      );
      const child = spawn(node, [binEntry, "check", "--config", "c.json", "--timeout", "60000"], {
        cwd: dir,
        stdio: "ignore",
      });
      const exit = new Promise<number | null>((resolve) => child.on("exit", (c) => resolve(c)));
      let pids: number[] = [];
      for (let i = 0; i < 320 && pids.length === 0; i++) {
        const text = await readFile(pidFile, "utf8").catch(() => "");
        if (text) pids = text.split(" ").map(Number);
        else await new Promise((r) => setTimeout(r, 25));
      }
      expect(pids).toHaveLength(2);
      child.kill("SIGINT");
      await new Promise((r) => setTimeout(r, 60));
      child.kill("SIGINT");
      expect(await exit).toBe(130);
      expect(await waitFor(() => !pids.some(alive))).toBe(true);
    },
    30_000,
  );
});
