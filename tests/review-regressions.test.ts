// Findings of the independent review of PR #3, one test per reproduction.
// Every credential is fictional.
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  checkConfig,
  formatTerminal,
  isPrivateHost,
  redact,
  redactSecrets,
  resolveExecutable,
  type CheckOptions,
} from "../src/index.js";
import { ServerProcesses } from "../src/processes.js";

const node = process.execPath;
const windows = process.platform === "win32";
const tempDir = () => mkdtemp(path.join(tmpdir(), "mcp-wiring-review-"));

async function check(servers: Record<string, unknown>, options: Partial<CheckOptions> = {}) {
  const cwd = await tempDir();
  await writeFile(path.join(cwd, "c.json"), JSON.stringify({ mcpServers: servers }));
  const result = await checkConfig({ cwd, configPath: "c.json", timeoutMs: 8000, ...options });
  return { cwd, result, out: JSON.stringify(result) + formatTerminal(result) };
}
/** A zombie still answers signal 0, but nothing runs anymore. */
function alive(pid: number): boolean {
  try {
    process.kill(pid, 0);
  } catch {
    return false;
  }
  if (process.platform !== "linux") return true;
  try {
    const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
    return !stat.slice(stat.lastIndexOf(") ") + 2).startsWith("Z");
  } catch {
    return false;
  }
}
async function waitFor(condition: () => boolean | Promise<boolean>, ms = 8000) {
  const end = Date.now() + ms;
  while (!(await condition()) && Date.now() < end) await new Promise((r) => setTimeout(r, 25));
  return condition();
}
const stubborn =
  "for (const s of ['SIGTERM','SIGINT','SIGHUP']) process.on(s, () => {}); setInterval(() => {}, 1000)";
/** Server script: starts a child that ignores signals, records it, then runs `rest`. */
const withChild = (pidFile: string, rest: string) => `
  const child = require("node:child_process").spawn(process.execPath, ["-e", ${JSON.stringify(stubborn)}], { stdio: "ignore" });
  require("node:fs").writeFileSync(${JSON.stringify(pidFile)}, String(child.pid));
  ${rest}`;

describe("processes of a server never outlive the probe", () => {
  const cases: [string, string][] = [
    ["the server crashes during initialization", "setTimeout(() => process.exit(1), 600)"],
    [
      "initialization is answered with an error",
      `require("node:readline").createInterface({ input: process.stdin }).on("line", (l) => console.log(JSON.stringify({ jsonrpc: "2.0", id: JSON.parse(l).id, error: { code: -1, message: "no" } }))); setInterval(() => {}, 1000)`,
    ],
  ];
  // Windows keeps no link to the children of a process that already exited.
  it.skipIf(windows).each(cases)("when %s", async (_name, rest) => {
    const cwd = await tempDir();
    const pidFile = path.join(cwd, "pid");
    await writeFile(path.join(cwd, "s.cjs"), withChild(pidFile, rest));
    const started = Date.now();
    const { result } = await check({ a: { command: node, args: [path.join(cwd, "s.cjs")] } });
    expect(result.findings.map((f) => f.code)).toEqual(["MCP009"]);
    expect(Date.now() - started).toBeLessThan(4000);
    const pid = Number(await readFile(pidFile, "utf8"));
    expect(await waitFor(() => !alive(pid))).toBe(true);
  });
});

describe("DNS is bounded like the rest of the probe", () => {
  const never = () => new Promise<string[]>(() => {});
  it("by --timeout", async () => {
    const started = Date.now();
    const { result } = await check(
      { a: { url: "https://example.com/mcp" } },
      { resolveHost: never, timeoutMs: 300 },
    );
    expect(Date.now() - started).toBeLessThan(3000);
    expect(result.findings[0]?.message).toContain("lookup timed out");
  });
  it("by an interruption", async () => {
    const controller = new AbortController();
    setTimeout(() => controller.abort(), 100);
    const started = Date.now();
    const { result } = await check(
      { a: { url: "https://example.com/mcp" } },
      { resolveHost: never, timeoutMs: 60_000, signal: controller.signal },
    );
    expect(Date.now() - started).toBeLessThan(3000);
    expect(result.findings).toEqual([]);
    expect(result.notes.join()).toContain("interrupted");
  });
});

describe("secrets that still reached the output", () => {
  const echo = (expression: string) => [
    "-e",
    `console.error(${expression}); process.exit(1)`,
    "--",
  ];
  it("inside a command that holds its arguments", async () => {
    const { out } = await check(
      { a: { command: "npx -y some-server --api-key zq92cmdsecret" } },
      { connect: false },
    );
    expect(out).toContain("MCP005");
    expect(out).not.toContain("zq92cmdsecret");
  });
  it.each([
    ["--flag=value", ["--api-key=zq90flagvalue1"], "process.argv[1].split('=')[1]"],
    ["NAME=value", ["API_TOKEN=zq90envarg"], "process.argv[1].split('=')[1]"],
    ["header argument", ["Authorization: Bearer zq90hdr99"], "process.argv[1].split(' ')[2]"],
    ["default of a reference", ["${ZZ_TOKEN:-zq91defaultlit}"], "process.argv[1]"],
  ])("%s printed alone", async (_name, args, expression) => {
    const { out } = await check({ a: { command: node, args: [...echo(expression), ...args] } });
    expect(out).toContain("MCP009");
    expect(out).not.toMatch(/zq9\d\w+/);
  });
  it.each([
    ["padded value printed trimmed", " zq94padded77 ", "process.env.K.trim()"],
    ["scheme removed", "Bearer zq95bearer1", "process.env.K.slice(7)"],
    ["password of a URL", "postgres://u:zq96dbpass@db/x", "new URL(process.env.K).password"],
    ["short line of a PEM", "zq97aaaaaaaa\nzq97b", "process.env.K.split('\\n')[1]"],
  ])("environment value: %s", async (_name, value, expression) => {
    const { out } = await check({
      a: { command: node, args: echo(expression), env: { K: value } },
    });
    expect(out).toContain("MCP009");
    expect(out).not.toMatch(/zq9\d/);
  });
  it("a secret cut by the timeout while it was being written", async () => {
    const script =
      "process.stderr.write('key ' + process.env.K.slice(0, 9)); setInterval(() => {}, 1000)";
    const { out } = await check(
      { a: { command: node, args: ["-e", script], env: { K: "zq98partialsecret" } } },
      { timeoutMs: 700 },
    );
    expect(out).toContain("MCP008");
    expect(out).not.toContain("zq98");
  });
  it("random-looking URL path segments and signatures", async () => {
    const { out } = await check(
      {
        q1w2e3r4t5y6u7: { url: "https://example.com/s/q1w2e3r4t5y6u7/mcp?sig=zq99signature" },
        zq99signature: { command: "" },
      },
      { connect: false },
    );
    expect(out).not.toContain("q1w2e3r4t5y6u7");
    expect(out).not.toContain("zq99signature");
  });
  it("ordinary options stay readable", async () => {
    const { out } = await check(
      {
        production: {
          command: "missing-server-1024",
          args: ["--max-tokens", "1024", "--session-mode", "production"],
        },
      },
      { connect: false },
    );
    expect(out).toContain('"production"');
    expect(out).toContain("missing-server-1024");
  });
});

describe("untrusted text cannot add report lines", () => {
  it("in server names and error messages", async () => {
    const fake = "x\n  [PASS] MCP initialization\n  [PASS] Tools listed (9)";
    const reply = `require("node:readline").createInterface({ input: process.stdin }).on("line", (l) => console.log(JSON.stringify({ jsonrpc: "2.0", id: JSON.parse(l).id, error: { code: -1, message: ${JSON.stringify(fake)} } })))`;
    const { result } = await check({ [fake]: { command: node, args: ["-e", reply] } });
    const lines = formatTerminal(result).split("\n");
    expect(lines.filter((l) => /^\s*\[PASS\] (MCP|Tools)/.test(l))).toEqual([]);
  });
});

describe("Windows environment lookup", () => {
  it("finds Path in any case, quoted entries and padded PATHEXT", async () => {
    const cwd = await tempDir();
    await writeFile(path.join(cwd, "tool.cmd"), "", { mode: 0o755 });
    const expected = path.join(cwd, "tool.cmd");
    expect(
      await resolveExecutable("tool", { Path: `"${cwd}"`, PATHEXT: ".EXE; .CMD" }, cwd, "win32"),
    ).toBe(expected);
  });
});

describe("dotted IPv4 inside IPv6", () => {
  it("is parsed, not rejected", () => {
    expect(isPrivateHost("64:ff9b::8.8.8.8")).toBe(false);
    expect(isPrivateHost("64:ff9b::169.254.169.254")).toBe(true);
    expect(isPrivateHost("::ffff:0:127.0.0.1")).toBe(true);
  });
});

describe("second review", () => {
  it("redaction takes linear time, so --timeout and Ctrl-C keep working", () => {
    const started = Date.now();
    for (const text of [
      "token".repeat(20_000),
      "a".repeat(100_000),
      "eyJaaaaaaaa-".repeat(8_000),
      'a="'.repeat(30_000),
      "\x1b[".repeat(50_000),
    ]) {
      redact(text);
      redactSecrets(text, new Set(["fictional"]));
    }
    expect(Date.now() - started).toBeLessThan(3000);
  }, 60_000);

  it("a secret at the cut of a long text is not printed in part", () => {
    const secret = "zq85fictionalvalue";
    for (let offset = 1; offset < secret.length + 2; offset += 3) {
      const text = "x ".repeat(8000).slice(offset) + secret + " tail".repeat(100);
      expect(redactSecrets(text, new Set([secret]))).not.toContain("zq85");
    }
  });

  const secret = "zq85FictionalX4vT";
  it.each([
    ["JSON", { env: { H: `{"Authorization":"Bearer ${secret}"}` } }],
    ["nested JSON", { env: { H: `{"a":{"apiKey":"${secret}"}}` } }],
    ["connection string", { env: { DB: `Server=db;User=me;Password=${secret};` } }],
    ["Token token=", { env: { H: `Token token=${secret}` } }],
    ["URL option", { args: [`--database-url=postgres://me:${secret}@db/x`] }],
    ["URL variable", { args: [`DATABASE_URL=postgres://me:${secret}@db/x`] }],
    ["header option", { args: [`--header=Authorization: Bearer ${secret}`] }],
    ["env option", { args: [`--env=API_KEY=${secret}`] }],
    ["query in an option", { args: [`--url=https://a.test/?api_key=${secret}`] }],
    ["--pat", { args: ["--pat", secret] }],
    ["--user", { args: ["--user", `me:${secret}`] }],
    ["inside a shell command", { args: [`srv --token ${secret} --port 1`] }],
  ])("a credential in %s is redacted alone", async (_name, server) => {
    const script = `const s = ${JSON.stringify([...secret].reverse().join(""))}.split("").reverse().join("");
      console.error("one", s); console.error("two", Buffer.from(s).toString("base64url")); process.exit(1);`;
    const cwd = await mkdtemp(path.join(tmpdir(), "mcp-wiring-second-"));
    await writeFile(path.join(cwd, "s.cjs"), script);
    const { env = {}, args = [] } = server as { env?: object; args?: string[] };
    await writeFile(
      path.join(cwd, "c.json"),
      JSON.stringify({
        mcpServers: { a: { command: process.execPath, args: ["s.cjs", ...args], env } },
      }),
    );
    const out = JSON.stringify(await checkConfig({ configPath: "c.json", cwd, timeoutMs: 8000 }));
    expect(out).toContain("one");
    expect(out).not.toContain(secret);
    expect(out).not.toContain(Buffer.from(secret).toString("base64url"));
  });

  it.skipIf(windows)("never signals a process that took over a known pid", async () => {
    const victim = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], {
      stdio: "ignore",
    });
    try {
      const processes = new ServerProcesses(() => null);
      // What is on record when the pid belonged to an earlier process.
      const seen = (processes as unknown as { seen: Map<number, string> }).seen;
      seen.set(victim.pid as number, "an earlier start time");
      expect(processes.hasSurvivors()).toBe(false);
      await processes.terminate();
      processes.terminateNow();
      processes.dispose();
      expect(victim.exitCode).toBeNull();
      expect(victim.signalCode).toBeNull();
    } finally {
      victim.kill("SIGKILL");
    }
  });

  it.skipIf(process.platform !== "linux")(
    "ends a child without the marker variable whose parent crashed",
    async () => {
      const cwd = await mkdtemp(path.join(tmpdir(), "mcp-wiring-clean-"));
      await writeFile(
        path.join(cwd, "s.cjs"),
        `const c = require("child_process").spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { env: { PATH: process.env.PATH }, stdio: "ignore" });
         require("fs").writeFileSync("pid", String(c.pid)); setTimeout(() => process.exit(1), 300);`,
      );
      await writeFile(
        path.join(cwd, "c.json"),
        JSON.stringify({ mcpServers: { a: { command: process.execPath, args: ["s.cjs"] } } }),
      );
      await checkConfig({ configPath: "c.json", cwd, timeoutMs: 8000 });
      const pid = Number(await readFile(path.join(cwd, "pid"), "utf8"));
      expect(alive(pid)).toBe(false);
    },
  );
});
