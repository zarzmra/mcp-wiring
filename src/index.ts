import { access, lstat, readFile, realpath } from "node:fs/promises";
import { constants } from "node:fs";
import path from "node:path";
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";
import { StdioClientTransport, getDefaultEnvironment } from "@modelcontextprotocol/client/stdio";

/** Provisional internal name. Final product name is pending owner decision. */
export const TOOL_NAME = "mcp-doctor";
export const VERSION = "0.1.0";

export type Severity = "error" | "warning";
export interface DiagnosticInfo {
  code: string;
  title: string;
  description: string;
  remediation: string;
  severity: Severity;
}
export const DIAGNOSTICS: Record<string, DiagnosticInfo> = {
  MCP001: {
    code: "MCP001",
    title: "Configuration file not found",
    description:
      "The requested MCP configuration file does not exist or no known configuration file was found.",
    remediation: "Pass an existing file with --config <path>, for example --config ./.mcp.json.",
    severity: "error",
  },
  MCP002: {
    code: "MCP002",
    title: "Invalid JSON",
    description: "The configuration file is not valid JSON.",
    remediation:
      "Fix the JSON syntax at the reported line and column. Remove comments and trailing commas unless your client supports JSONC.",
    severity: "error",
  },
  MCP003: {
    code: "MCP003",
    title: "Invalid MCP configuration structure",
    description:
      "The JSON parses but a server entry does not match the expected configuration structure.",
    remediation:
      "Compare the entry with your client's documented format: stdio servers need command/args/env, HTTP servers need url/headers.",
    severity: "error",
  },
  MCP004: {
    code: "MCP004",
    title: "Missing command",
    description: "A stdio MCP server has no executable command configured.",
    remediation: 'Add a non-empty "command" string, or configure a "url" for a remote server.',
    severity: "error",
  },
  MCP005: {
    code: "MCP005",
    title: "Executable not found",
    description:
      "The configured executable could not be resolved as an absolute/relative path or through PATH.",
    remediation:
      "Verify the executable name, install the server package, or use an absolute path. Check PATH in the environment your client launches from.",
    severity: "error",
  },
  MCP006: {
    code: "MCP006",
    title: "Missing environment variable",
    description:
      "The configuration references an environment variable that is not set and has no default.",
    remediation:
      "Export the named variable before starting your MCP client, or add a default such as ${NAME:-default} where your client supports it.",
    severity: "error",
  },
  MCP007: {
    code: "MCP007",
    title: "Invalid arguments",
    description: "The args value is not a list of strings.",
    remediation:
      'Set "args" to a JSON array of strings, one argument per element. Do not join arguments into one shell string.',
    severity: "error",
  },
  MCP008: {
    code: "MCP008",
    title: "Server startup timeout",
    description:
      "The server process did not complete the MCP initialization handshake within the timeout.",
    remediation:
      "Run the command manually to see startup errors, remove interactive prompts, and increase --timeout if the server is legitimately slow.",
    severity: "error",
  },
  MCP009: {
    code: "MCP009",
    title: "MCP initialization failed",
    description: "The server started but MCP protocol initialization failed.",
    remediation:
      "Check that the process speaks MCP over stdio (logs must go to stderr, not stdout) and supports a compatible protocol version.",
    severity: "error",
  },
  MCP010: {
    code: "MCP010",
    title: "Tools list unavailable",
    description: "Initialization succeeded but listing tools failed.",
    remediation:
      "Check the server's tools/list implementation and its stderr output for errors after startup.",
    severity: "error",
  },
  MCP011: {
    code: "MCP011",
    title: "Unsafe configuration path or destination",
    description:
      "The configuration path resolves outside the working directory through a symlink, or a remote server points at a private/local address.",
    remediation:
      "Use a configuration file inside the project, or pass --allow-local only for a local server you intentionally run.",
    severity: "warning",
  },
  MCP012: {
    code: "MCP012",
    title: "Unsupported configuration format",
    description:
      "No supported MCP configuration shape (mcpServers, servers, or OpenCode mcp) was found.",
    remediation:
      "Use a documented client format. This tool does not guess or silently reinterpret unknown formats.",
    severity: "error",
  },
};

export interface Finding {
  code: string;
  severity: Severity;
  server?: string;
  message: string;
  remediation: string;
}
export interface CheckLine {
  server?: string;
  label: string;
  status: "pass" | "fail" | "skip";
}
export interface ServerConfig {
  name: string;
  transport: "stdio" | "http";
  command?: string;
  args: string[];
  env: Record<string, string>;
  url?: string;
  headers: Record<string, string>;
  disabled: boolean;
}
export interface ParsedConfig {
  format: string;
  servers: ServerConfig[];
  findings: Finding[];
}
export interface CheckResult {
  tool: string;
  version: string;
  configFile: string;
  format: string;
  servers: string[];
  summary: { passed: number; failed: number; skipped: number };
  checks: CheckLine[];
  findings: Finding[];
}
export interface CheckOptions {
  configPath?: string;
  cwd?: string;
  timeoutMs?: number;
  strict?: boolean;
  allowLocal?: boolean;
  connect?: boolean;
  env?: Record<string, string | undefined>;
}

function finding(code: string, message: string, server?: string): Finding {
  const info = DIAGNOSTICS[code] as DiagnosticInfo;
  return {
    code,
    severity: info.severity,
    ...(server ? { server } : {}),
    message,
    remediation: info.remediation,
  };
}
export function explain(code: string): DiagnosticInfo | undefined {
  return DIAGNOSTICS[code.toUpperCase()];
}
export function redact(text: string): string {
  return text
    .replace(/(Bearer\s+)[A-Za-z0-9._~+/-]+=*/gi, "$1[REDACTED]")
    .replace(/((?:api[_-]?key|token|secret|password)["'\s:=]+)[^\s"',}]+/gi, "$1[REDACTED]")
    .replace(/\b(?:sk|ghp|github_pat|xox[baprs])[-_][A-Za-z0-9_-]{8,}\b/g, "[REDACTED]");
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
function stringRecord(v: unknown): Record<string, string> | undefined {
  if (v === undefined) return {};
  if (!isRecord(v)) return undefined;
  const out: Record<string, string> = {};
  for (const [k, val] of Object.entries(v)) {
    if (typeof val !== "string") return undefined;
    out[k] = val;
  }
  return out;
}

function normalizeServer(
  name: string,
  raw: unknown,
  format: string,
  findings: Finding[],
): ServerConfig | undefined {
  if (!isRecord(raw)) {
    findings.push(finding("MCP003", `Server "${name}" must be an object.`, name));
    return undefined;
  }
  const disabled = raw["disabled"] === true || raw["enabled"] === false;
  // OpenCode local: command is [executable, ...args], environment instead of env.
  if (format === "opencode") {
    if (raw["type"] === "remote") {
      const url = typeof raw["url"] === "string" ? raw["url"] : undefined;
      if (!url)
        findings.push(finding("MCP003", `Remote server "${name}" is missing a url string.`, name));
      const headers = stringRecord(raw["headers"]);
      if (!headers)
        findings.push(
          finding("MCP003", `Server "${name}" headers must map names to strings.`, name),
        );
      return {
        name,
        transport: "http",
        args: [],
        env: {},
        ...(url ? { url } : {}),
        headers: headers ?? {},
        disabled,
      };
    }
    const cmd = raw["command"];
    let command: string | undefined;
    let args: string[] = [];
    if (Array.isArray(cmd) && cmd.every((c) => typeof c === "string") && cmd.length > 0) {
      command = cmd[0];
      args = cmd.slice(1);
    } else if (cmd === undefined) {
      findings.push(finding("MCP004", `Server "${name}" has no command.`, name));
    } else {
      findings.push(
        finding(
          "MCP007",
          `Server "${name}" command must be an array of strings in OpenCode format.`,
          name,
        ),
      );
    }
    const env = stringRecord(raw["environment"] ?? raw["env"]);
    if (!env)
      findings.push(
        finding("MCP003", `Server "${name}" environment must map names to strings.`, name),
      );
    return {
      name,
      transport: "stdio",
      ...(command ? { command } : {}),
      args,
      env: env ?? {},
      headers: {},
      disabled,
    };
  }
  const type = typeof raw["type"] === "string" ? raw["type"] : undefined;
  const url = typeof raw["url"] === "string" ? raw["url"] : undefined;
  if (url !== undefined || type === "http" || type === "sse" || type === "streamable-http") {
    if (!url)
      findings.push(finding("MCP003", `Remote server "${name}" is missing a url string.`, name));
    const headers = stringRecord(raw["headers"]);
    if (!headers)
      findings.push(finding("MCP003", `Server "${name}" headers must map names to strings.`, name));
    return {
      name,
      transport: "http",
      args: [],
      env: {},
      ...(url ? { url } : {}),
      headers: headers ?? {},
      disabled,
    };
  }
  const command =
    typeof raw["command"] === "string" && raw["command"].length > 0 ? raw["command"] : undefined;
  if (!command) findings.push(finding("MCP004", `Server "${name}" has no command.`, name));
  let args: string[] = [];
  if (raw["args"] !== undefined) {
    if (Array.isArray(raw["args"]) && raw["args"].every((a) => typeof a === "string"))
      args = raw["args"] as string[];
    else
      findings.push(finding("MCP007", `Server "${name}" args must be an array of strings.`, name));
  }
  const env = stringRecord(raw["env"]);
  if (!env)
    findings.push(finding("MCP003", `Server "${name}" env must map names to strings.`, name));
  return {
    name,
    transport: "stdio",
    ...(command ? { command } : {}),
    args,
    env: env ?? {},
    headers: {},
    disabled,
  };
}

export function parseConfigText(text: string): ParsedConfig {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const posMatch = /position (\d+)/.exec(msg);
    let where = "";
    if (posMatch) {
      const pos = Number(posMatch[1]);
      const before = text.slice(0, pos);
      const line = before.split("\n").length;
      const col = pos - before.lastIndexOf("\n");
      where = ` at line ${line}, column ${col}`;
    }
    return {
      format: "unknown",
      servers: [],
      findings: [finding("MCP002", `Invalid JSON${where}.`)],
    };
  }
  if (!isRecord(data)) {
    return {
      format: "unknown",
      servers: [],
      findings: [finding("MCP003", "Configuration root must be a JSON object.")],
    };
  }
  const findings: Finding[] = [];
  let format: string | undefined;
  let entries: Record<string, unknown> | undefined;
  if (isRecord(data["mcpServers"])) {
    format = "mcpServers";
    entries = data["mcpServers"];
  } else if (isRecord(data["servers"])) {
    format = "servers";
    entries = data["servers"];
  } else if (isRecord(data["mcp"])) {
    format = "opencode";
    const mcp = data["mcp"];
    entries = isRecord(mcp["servers"]) ? (mcp["servers"] as Record<string, unknown>) : mcp;
  }
  if (!format || !entries) {
    return {
      format: "unknown",
      servers: [],
      findings: [
        finding("MCP012", "No mcpServers, servers, or mcp object found in configuration."),
      ],
    };
  }
  const servers: ServerConfig[] = [];
  for (const [name, raw] of Object.entries(entries)) {
    const s = normalizeServer(name, raw, format, findings);
    if (s) servers.push(s);
  }
  if (servers.length === 0 && findings.length === 0) {
    findings.push(finding("MCP003", "Configuration contains no MCP servers."));
  }
  return { format, servers, findings };
}

const ENV_REF =
  /\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}|\{env:([A-Za-z_][A-Za-z0-9_]*)\}/g;
export function envRefs(value: string): { name: string; hasDefault: boolean }[] {
  const out: { name: string; hasDefault: boolean }[] = [];
  for (const m of value.matchAll(ENV_REF)) {
    out.push({ name: (m[1] ?? m[3]) as string, hasDefault: m[2] !== undefined });
  }
  return out;
}
export function expandEnv(value: string, env: Record<string, string | undefined>): string {
  return value.replace(
    ENV_REF,
    (_all, a: string | undefined, def: string | undefined, b: string | undefined) => {
      const name = (a ?? b) as string;
      return env[name] ?? def ?? "";
    },
  );
}

export async function resolveExecutable(
  command: string,
  env: Record<string, string | undefined>,
  cwd: string,
): Promise<string | undefined> {
  const candidates: string[] = [];
  if (command.includes("/") || command.includes("\\")) {
    candidates.push(path.isAbsolute(command) ? command : path.resolve(cwd, command));
  } else {
    const dirs = (env["PATH"] ?? "").split(path.delimiter).filter(Boolean);
    const exts =
      process.platform === "win32" ? (env["PATHEXT"] ?? ".EXE;.CMD;.BAT").split(";") : [""];
    for (const dir of dirs)
      for (const ext of exts) candidates.push(path.join(dir, command + ext.toLowerCase()));
  }
  for (const c of candidates) {
    try {
      await access(c, constants.X_OK);
      return c;
    } catch {
      // try next candidate
    }
  }
  return undefined;
}

export function isPrivateHost(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (h === "localhost" || h.endsWith(".local") || h === "::1") return true;
  const parts = h.split(".").map(Number);
  if (parts.length === 4 && parts.every((p) => Number.isInteger(p))) {
    const [a, b] = parts as [number, number, number, number];
    return (
      a === 127 ||
      a === 10 ||
      (a === 192 && b === 168) ||
      (a === 172 && b >= 16 && b <= 31) ||
      a === 0
    );
  }
  return h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd");
}

const DISCOVERY = [
  ".mcp.json",
  path.join(".cursor", "mcp.json"),
  path.join(".vscode", "mcp.json"),
  "opencode.json",
  "mcp.json",
];

async function withTimeout<T>(p: Promise<T>, ms: number): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<never>((_res, rej) => {
    timer = setTimeout(() => rej(new Error("__timeout__")), ms);
  });
  try {
    return await Promise.race([p, timeout]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function probeServer(
  server: ServerConfig,
  opts: Required<Pick<CheckOptions, "timeoutMs" | "allowLocal">> & {
    env: Record<string, string | undefined>;
    cwd: string;
  },
  checks: CheckLine[],
  findings: Finding[],
): Promise<void> {
  const client = new Client({ name: TOOL_NAME, version: VERSION });
  let transport: StdioClientTransport | StreamableHTTPClientTransport | undefined;
  let stderrTail = "";
  try {
    if (server.transport === "stdio") {
      const expandedEnv: Record<string, string> = { ...getDefaultEnvironment() };
      for (const [k, v] of Object.entries(server.env)) expandedEnv[k] = expandEnv(v, opts.env);
      transport = new StdioClientTransport({
        command: expandEnv(server.command as string, opts.env),
        args: server.args.map((a) => expandEnv(a, opts.env)),
        env: expandedEnv,
        stderr: "pipe",
        cwd: opts.cwd,
        maxBufferSize: 1024 * 1024,
      });
      transport.stderr?.on("data", (chunk: Buffer) => {
        stderrTail = (stderrTail + chunk.toString("utf8")).slice(-4096);
      });
    } else {
      const url = new URL(expandEnv(server.url as string, opts.env));
      if (isPrivateHost(url.hostname) && !opts.allowLocal) {
        findings.push(
          finding(
            "MCP011",
            `Server "${server.name}" points at a private/local address (${url.hostname}); connection blocked. Pass --allow-local to probe it intentionally.`,
            server.name,
          ),
        );
        checks.push({ server: server.name, label: "MCP initialization", status: "skip" });
        checks.push({ server: server.name, label: "Tools listed", status: "skip" });
        return;
      }
      const headers: Record<string, string> = {};
      for (const [k, v] of Object.entries(server.headers)) headers[k] = expandEnv(v, opts.env);
      transport = new StreamableHTTPClientTransport(url, { requestInit: { headers } });
    }
    try {
      await withTimeout(client.connect(transport), opts.timeoutMs);
    } catch (err) {
      const isTimeout = err instanceof Error && err.message === "__timeout__";
      const detail = redact(stderrTail.trim().split("\n").slice(-2).join(" ")).slice(0, 200);
      findings.push(
        finding(
          isTimeout ? "MCP008" : "MCP009",
          `Server "${server.name}" ${isTimeout ? `did not initialize within ${opts.timeoutMs}ms` : "failed MCP initialization"}${detail ? `: ${detail}` : ""}.`,
          server.name,
        ),
      );
      checks.push({ server: server.name, label: "MCP initialization", status: "fail" });
      checks.push({ server: server.name, label: "Tools listed", status: "skip" });
      return;
    }
    checks.push({ server: server.name, label: "MCP initialization", status: "pass" });
    try {
      const { tools } = await withTimeout(client.listTools(), opts.timeoutMs);
      checks.push({ server: server.name, label: `Tools listed (${tools.length})`, status: "pass" });
    } catch {
      findings.push(
        finding(
          "MCP010",
          `Server "${server.name}" initialized but tools/list failed.`,
          server.name,
        ),
      );
      checks.push({ server: server.name, label: "Tools listed", status: "fail" });
    }
  } finally {
    try {
      await client.close();
    } catch {
      // already closed / failed transport
    }
    try {
      await transport?.close();
    } catch {
      // process already gone
    }
  }
}

export async function checkConfig(options: CheckOptions = {}): Promise<CheckResult> {
  const cwd = options.cwd ?? process.cwd();
  const env = options.env ?? process.env;
  const timeoutMs = options.timeoutMs ?? 10000;
  const findings: Finding[] = [];
  const checks: CheckLine[] = [];
  let configPath = options.configPath ? path.resolve(cwd, options.configPath) : undefined;
  if (!configPath) {
    for (const rel of DISCOVERY) {
      const candidate = path.join(cwd, rel);
      try {
        await access(candidate, constants.R_OK);
        configPath = candidate;
        break;
      } catch {
        // keep looking
      }
    }
  }
  const display = configPath ? path.relative(cwd, configPath) || configPath : "(none found)";
  const finish = (format: string, servers: string[]): CheckResult => ({
    tool: TOOL_NAME,
    version: VERSION,
    configFile: display,
    format,
    servers,
    summary: {
      passed: checks.filter((c) => c.status === "pass").length,
      failed: checks.filter((c) => c.status === "fail").length,
      skipped: checks.filter((c) => c.status === "skip").length,
    },
    checks,
    findings,
  });
  if (!configPath) {
    findings.push(
      finding("MCP001", `No MCP configuration found. Looked for: ${DISCOVERY.join(", ")}.`),
    );
    checks.push({ label: "Configuration file found", status: "fail" });
    return finish("unknown", []);
  }
  try {
    const st = await lstat(configPath);
    if (st.isSymbolicLink()) {
      const real = await realpath(configPath);
      const rel = path.relative(cwd, real);
      if (rel.startsWith("..") || path.isAbsolute(rel)) {
        findings.push(
          finding(
            "MCP011",
            `Configuration file is a symlink resolving outside the working directory: ${display}.`,
          ),
        );
        if (options.strict) {
          checks.push({ label: "Configuration path safe", status: "fail" });
          return finish("unknown", []);
        }
      }
    }
  } catch {
    findings.push(finding("MCP001", `Configuration file not found: ${display}.`));
    checks.push({ label: "Configuration file found", status: "fail" });
    return finish("unknown", []);
  }
  const text = await readFile(configPath, "utf8");
  const parsed = parseConfigText(text);
  findings.push(...parsed.findings);
  if (parsed.servers.length === 0) {
    checks.push({ label: "Configuration parsed", status: "fail" });
    return finish(parsed.format, []);
  }
  checks.push({
    label: "Configuration parsed",
    status: parsed.findings.length === 0 ? "pass" : "fail",
  });
  for (const server of parsed.servers) {
    if (server.disabled) {
      checks.push({ server: server.name, label: "Disabled in configuration", status: "skip" });
      continue;
    }
    const hasParseFinding = findings.some((f) => f.server === server.name);
    // Environment references (names only, never values).
    const values = [
      server.command ?? "",
      server.url ?? "",
      ...server.args,
      ...Object.values(server.env),
      ...Object.values(server.headers),
    ];
    const missing = new Set<string>();
    for (const v of values)
      for (const ref of envRefs(v))
        if (!ref.hasDefault && env[ref.name] === undefined) missing.add(ref.name);
    for (const name of missing)
      findings.push(
        finding(
          "MCP006",
          `Server "${server.name}" references missing environment variable ${name}.`,
          server.name,
        ),
      );
    checks.push({
      server: server.name,
      label: "Environment validated",
      status: missing.size === 0 ? "pass" : "fail",
    });
    let staticOk = !hasParseFinding && missing.size === 0;
    if (server.transport === "stdio" && server.command) {
      const resolved = await resolveExecutable(expandEnv(server.command, env), env, cwd);
      if (resolved) checks.push({ server: server.name, label: "Command resolved", status: "pass" });
      else {
        findings.push(
          finding(
            "MCP005",
            `Server "${server.name}" executable "${server.command}" could not be resolved.`,
            server.name,
          ),
        );
        checks.push({ server: server.name, label: "Command resolved", status: "fail" });
        staticOk = false;
      }
    }
    if (server.transport === "http" && server.url) {
      try {
        new URL(expandEnv(server.url, env));
        checks.push({ server: server.name, label: "URL valid", status: "pass" });
      } catch {
        findings.push(
          finding("MCP003", `Server "${server.name}" url is not a valid URL.`, server.name),
        );
        checks.push({ server: server.name, label: "URL valid", status: "fail" });
        staticOk = false;
      }
    }
    if (!staticOk || options.connect === false) {
      checks.push({ server: server.name, label: "MCP initialization", status: "skip" });
      checks.push({ server: server.name, label: "Tools listed", status: "skip" });
      continue;
    }
    await probeServer(
      server,
      { timeoutMs, allowLocal: options.allowLocal ?? false, env, cwd },
      checks,
      findings,
    );
  }
  if (options.strict) for (const f of findings) if (f.severity === "warning") f.severity = "error";
  return finish(
    parsed.format,
    parsed.servers.map((s) => s.name),
  );
}

export function exitCodeFor(result: CheckResult, strict = false): number {
  const failed = result.findings.some(
    (f) => f.severity === "error" || (strict && f.severity === "warning"),
  );
  return failed ? 1 : 0;
}

export function formatTerminal(result: CheckResult, color = false): string {
  const paint = (code: string, s: string): string => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
  const lines: string[] = [];
  lines.push(paint("1", "MCP Doctor (provisional name)"));
  lines.push("Configuration");
  lines.push(`  File: ${result.configFile}`);
  lines.push(`  Format: ${result.format}`);
  lines.push(`  Servers found: ${result.servers.length}`);
  let current: string | undefined;
  for (const check of result.checks) {
    if (check.server && check.server !== current) {
      current = check.server;
      lines.push(`Server: ${current}`);
    }
    const tag =
      check.status === "pass"
        ? paint("32", "[PASS]")
        : check.status === "fail"
          ? paint("31", "[FAIL]")
          : paint("33", "[SKIP]");
    lines.push(`  ${tag} ${check.label}`);
  }
  lines.push("Result");
  lines.push(`  ${result.summary.passed} checks passed`);
  lines.push(`  ${result.findings.length} issue(s) found`);
  lines.push(`  ${result.summary.skipped} checks skipped`);
  for (const f of result.findings) {
    lines.push("");
    lines.push(`${f.code}  ${(DIAGNOSTICS[f.code] as DiagnosticInfo).title}`);
    lines.push(redact(f.message));
    lines.push("Suggested fix:");
    lines.push(f.remediation);
  }
  return lines.join("\n");
}
