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

describe("private destinations", () => {
  it.each(["::127.0.0.1", "::a00:1"])("%s is private", (host) => {
    expect(isPrivateHost(host)).toBe(true);
  });
});
