import { access, lstat, readFile, realpath, stat } from "node:fs/promises";
import { constants } from "node:fs";
import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import { StringDecoder } from "node:string_decoder";
import path from "node:path";
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";
import { StdioClientTransport, getDefaultEnvironment } from "@modelcontextprotocol/client/stdio";
import { PROBE_MARKER, ServerProcesses } from "./processes.js";

/** Product name approved by the owner on 2026-12-21. */
export const TOOL_NAME = "mcp-wiring";
export const VERSION = "0.1.1";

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
      "The configuration path resolves outside the working directory through a symlink (file or parent directory), or a remote server points at a private/local address, including a hostname that resolves to one.",
    remediation:
      "Use a configuration file inside the project (fatal under --strict), or pass --allow-local only for a local server you intentionally run.",
    severity: "warning",
  },
  MCP012: {
    code: "MCP012",
    title: "Unsupported configuration format",
    description:
      "No supported MCP configuration shape (mcpServers, servers, or OpenCode mcp) was found, or the server uses a transport that is not probed (SSE).",
    remediation:
      "Use a documented client format. SSE-only servers are validated statically; use a Streamable HTTP endpoint for a live probe. This tool does not guess or silently reinterpret unknown formats.",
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
  transport: "stdio" | "http" | "sse";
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
  summary: {
    passed: number;
    failed: number;
    skipped: number;
    /**
     * Enabled servers whose MCP initialization actually succeeded, versus
     * enabled servers that were not reached (blocked, not authorized, SSE,
     * --no-connect, static errors or a failed probe).
     */
    connectivity: { verified: number; notVerified: number };
  };
  /**
   * Whether servers could be started/contacted: "authorized" (explicit
   * --config or --connect), "not-authorized" (auto-discovered configuration
   * without --connect: nothing was started) or "disabled" (--no-connect).
   */
  connection: "authorized" | "not-authorized" | "disabled";
  /** Plain-language notes about what was not verified. */
  notes: string[];
  checks: CheckLine[];
  findings: Finding[];
}
export interface CheckOptions {
  configPath?: string;
  cwd?: string;
  timeoutMs?: number;
  strict?: boolean;
  allowLocal?: boolean;
  /**
   * true: start/contact servers. false: never (static checks only).
   * Omitted: servers are started only when configPath was given explicitly;
   * an auto-discovered configuration is never executed without connect: true,
   * because starting a stdio server runs the command written in that file.
   */
  connect?: boolean;
  /** Include the (sanitized, redacted) remote HTTP error body in MCP009. */
  verbose?: boolean;
  env?: Record<string, string | undefined>;
  /**
   * Abort to stop early: the server being probed is terminated with its whole
   * process tree and the remaining servers are not started.
   */
  signal?: AbortSignal;
  /**
   * Resolver used for the DNS private-address check before probing an HTTP
   * hostname. Injectable for tests; defaults to the system resolver
   * (dns.lookup with all addresses). Must return every A/AAAA address.
   */
  resolveHost?: (hostname: string) => Promise<string[]>;
}

function finding(code: string, message: string, server?: string, severity?: Severity): Finding {
  const info = DIAGNOSTICS[code] as DiagnosticInfo;
  return {
    code,
    severity: severity ?? info.severity,
    ...(server ? { server } : {}),
    message,
    remediation: info.remediation,
  };
}
export function explain(code: string): DiagnosticInfo | undefined {
  return DIAGNOSTICS[code.toUpperCase()];
}
const SENSITIVE_KEY =
  "(?:api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|token|secret|password|passwd|credentials?|authorization|cookie|session(?:[_-]?id)?)";
const SENSITIVE_WORD = new RegExp(SENSITIVE_KEY, "i");
/**
 * Longest text that is redacted. The rest is dropped: untrusted text must not
 * keep the event loop busy, or neither --timeout nor Ctrl-C would work.
 */
const MAX_REDACTED = 16_000;
/**
 * Neutralize terminal control sequences in untrusted text (server stderr,
 * remote error bodies, configuration strings) so it cannot clear the screen,
 * set the terminal title, recolor output or fake result lines. Complete
 * ESC sequences (CSI, OSC, DCS/SOS/PM/APC, two-byte escapes) are removed
 * first so their payload does not leak as text, then every remaining C0
 * control (except tab and newline), DEL, and C1 control (U+0080-U+009F,
 * including the 8-bit CSI U+009B and OSC U+009D) is dropped. A carriage
 * return is dropped too: it can overwrite an earlier part of the line.
 */
export function sanitizeControl(text: string): string {
  return (
    text
      // OSC / DCS / SOS / PM / APC, 7-bit or 8-bit introducer, terminated by
      // BEL, ST (ESC \) or 8-bit ST; an unterminated one runs to the end.
      .replace(
        // eslint-disable-next-line no-control-regex -- matching control characters is the point
        /(?:\x1b[\]PX^_]|[\u0090\u0098\u009d\u009e\u009f])[\s\S]*?(?:\x07|\x1b\\|\u009c|$)/g,
        "",
      )
      // CSI, 7-bit (ESC [) or 8-bit (U+009B): parameters, intermediates, final byte.
      // eslint-disable-next-line no-control-regex -- matching control characters is the point
      .replace(/(?:\x1b\[|\u009b)[0-?]*[ -/]*[@-~]?/g, "")
      // Any other escape: ESC plus optional intermediates and a final byte.
      // eslint-disable-next-line no-control-regex -- matching control characters is the point
      .replace(/\x1b[ -/]*[0-~]?/g, "")
      // Remaining C0 controls except \t and \n, DEL, and C1 controls.
      // eslint-disable-next-line no-control-regex -- matching control characters is the point
      .replace(/[\x00-\x08\x0b-\x1f\x7f-\u009f]/g, "")
      // Invisible and bidirectional characters, Unicode line separators.
      .replace(/[\u061c\u200b\u200e\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g, "")
  );
}
/**
 * Redact credential-shaped values from arbitrary text (server stderr, SDK
 * error messages, our own findings) before it reaches terminal or JSON.
 * Covers Authorization schemes, JWTs, URL userinfo, sensitive KEY=value /
 * "key": "value" pairs (including names like MY_CREDENTIAL), and common
 * provider token prefixes. Exact known secret values from the configuration
 * are removed separately by redactSecrets().
 */
export function redact(text: string): string {
  return (
    sanitizeControl(text)
      .replace(
        /([a-z][a-z0-9+.-]{0,30}:\/\/)(?:[^\s/@:]+(?::[^\s/@]*)?|:[^\s/@]+)@/gi,
        "$1[REDACTED]@",
      )
      .replace(/\b(Bearer|Basic|Digest|Token)\s+[A-Za-z0-9._~+/=-]+/gi, "$1 [REDACTED]")
      .replace(/\b(response|nonce|cnonce)\s*=\s*("[^"]*"|'[^']*'|[^\s"',}]+)/gi, "$1=[REDACTED]")
      .replace(
        /\beyJ[A-Za-z0-9_-]{8,4000}\.[A-Za-z0-9_-]{8,4000}\.[A-Za-z0-9_-]{4,}\b/g,
        "[REDACTED]",
      )
      // Whole names only, then a look inside: a pattern that searches for the
      // word within the name takes cubic time on "tokentokentoken...".
      .replace(
        /(?<![\w.-])([\w.-]+)(["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s"',}]+)/g,
        (all, name: string, separator: string) =>
          SENSITIVE_WORD.test(name) ? `${name}${separator}[REDACTED]` : all,
      )
      .replace(/\b(?:sk|rk|pk)[-_](?:live|test)[-_][A-Za-z0-9_-]{8,}\b/g, "[REDACTED]")
      .replace(
        /\b(?:sk|ghp|gho|ghu|ghs|ghr|github_pat|xox[baprs]|glpat|npm|pypi)[-_][A-Za-z0-9_-]{8,}\b/g,
        "[REDACTED]",
      )
      .replace(/\bAKIA[0-9A-Z]{16}\b/g, "[REDACTED]")
      .replace(/\bAIza[A-Za-z0-9_-]{20,}\b/g, "[REDACTED]")
  );
}
/** Remove exact occurrences of known secret values, then apply redact(). */
export function redactSecrets(text: string, secrets: Iterable<string>): string {
  // Sanitize first: a secret split by control sequences ("sec\x1b[0mret")
  // must still match the exact value once the sequences are removed.
  let out = sanitizeControl(
    text.length > MAX_REDACTED ? dropPartialSecret(text.slice(0, MAX_REDACTED), secrets) : text,
  );
  // Longest first: replacing "abcd" before "abcdefgh" would break the longer
  // match and leave "efgh" visible.
  for (const secret of [...secrets].sort((a, b) => b.length - a.length)) {
    if (secret.length >= 4) out = out.split(secret).join("[REDACTED]");
  }
  return redact(out);
}
/**
 * The output may stop in the middle of a secret (a timeout, a crash): remove
 * a trailing piece that is the beginning of one.
 */
function dropPartialSecret(text: string, secrets: Iterable<string>): string {
  const end = sanitizeControl(text).trimEnd();
  let cut = 0;
  for (const secret of secrets)
    for (let n = Math.min(secret.length - 1, end.length); n >= 4 && n > cut; n--)
      if (end.endsWith(secret.slice(0, n))) cut = n;
  return cut > 0 ? `${end.slice(0, end.length - cut)}[REDACTED]` : text;
}
/** "--api-key", "API_TOKEN", "sessionId": the name ends in a credential word. */
const CREDENTIAL_NAME =
  /(?:^|-)(?:api-?key|key|token|secret|\w*password|passwd|passphrase|pass|pwd|pat|credentials?|auth|authorization|cookie|session-?id|sig|signature)$/;
function isCredentialName(name: string): boolean {
  return CREDENTIAL_NAME.test(
    name
      .replace(/([a-z0-9])([A-Z])/g, "$1-$2")
      .replace(/[_.]/g, "-")
      .toLowerCase(),
  );
}
/** Long and mixed enough to be a generated value rather than a word. */
function looksGenerated(value: string): boolean {
  return value.length >= 12 && /\d/.test(value) && /[a-z]/i.test(value) && !/[.\s]/.test(value);
}
function percentDecoded(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value; // a malformed escape is kept as written
  }
}
/** Variables that describe the machine; hiding them only makes output unreadable. */
const PUBLIC_VARIABLES = new Set([
  "HOME",
  "USERPROFILE",
  "PATH",
  "PWD",
  "USER",
  "USERNAME",
  "TMPDIR",
  "TEMP",
  "TMP",
]);
/**
 * Every value of a server entry that must never be echoed: env and header
 * values and the credentials inside them, and the credentials in command,
 * args and url. A credential can be wrapped in a scheme ("Bearer X"), a pair
 * ("Password=X;", "sid=X"), JSON, a URL or an option ("--header=...").
 */
function collectSecrets(
  server: ServerConfig,
  env: Record<string, string | undefined>,
  cwd: string,
  secrets: Set<string>,
): void {
  const addOne = (value: string) => {
    if (value.length < 4) return;
    secrets.add(value);
    // The forms a server's own log or a URL in an error message would show.
    const json = JSON.stringify(value).slice(1, -1);
    secrets.add(json);
    secrets.add(
      json.replace(/[^\0-\x7f]/g, (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, "0")}`),
    );
    secrets.add(
      value.replace(/[&<>"']/g, (ch) => (ch === '"' ? "&quot;" : `&${HTML_ENTITIES[ch]};`)),
    );
    for (const encoding of ["base64", "base64url"] as const) {
      const encoded = Buffer.from(value).toString(encoding);
      secrets.add(encoded).add(encoded.replace(/=+$/, ""));
    }
    try {
      const encoded = encodeURIComponent(value);
      secrets.add(encoded).add(new URLSearchParams({ v: value }).toString().slice(2));
      secrets.add(encoded.replace(/%../g, (escape) => escape.toLowerCase()));
    } catch {
      // a lone surrogate has no URL form
    }
  };
  const add = (value: string | undefined) => {
    if (!value) return;
    const clean = sanitizeControl(value);
    addOne(clean);
    addOne(clean.trim());
    if (clean.includes("\n")) for (const line of clean.split("\n")) addOne(line.trim());
  };
  /** A whole value plus the credentials it wraps. */
  const addCredential = (value: string, depth = 0) => {
    add(value);
    const wrapped =
      /^(?:Bearer|Basic|Token|Digest|ApiKey)\s+(\S{4,})$/i.exec(value.trim()) ??
      /^[A-Za-z][\w-]*\s+(\S{8,})$/.exec(value.trim());
    add(wrapped?.[1]);
    if (wrapped && /^basic\s/i.test(value.trim())) {
      const decoded = Buffer.from(wrapped[1] as string, "base64").toString("utf8");
      add(decoded);
      add(decoded.slice(decoded.indexOf(":") + 1));
    }
    scan(value, depth);
  };
  /** Credentials inside a text that is not one itself. */
  const scan = (text: string, depth = 0) => {
    if (depth > 4 || text.length > MAX_REDACTED) return;
    if (/^\s*[{[]/.test(text)) {
      try {
        scanJson(JSON.parse(text), "", depth + 1);
        return;
      } catch {
        // not JSON
      }
    }
    addUrlSecrets(text);
    // "--name=value", "NAME=value", "Header: value"; the value may be another.
    const pair = /^-{0,2}([A-Za-z][\w.-]*)\s*[=:]\s*(?!\/\/)(\S.*)$/s.exec(text);
    if (pair) {
      if (isCredentialName(pair[1] as string)) addCredential(pair[2] as string, depth + 1);
      else scan(pair[2] as string, depth + 1);
    }
    // "Server=x;Password=y", "Token token=y", "sh -c 'x --token y'"
    const parts = text.split(/[\s;,&]+/).filter(Boolean);
    if (parts.length > 1) scanWords(parts, depth + 1);
  };
  const scanWords = (words: string[], depth = 0) => {
    words.forEach((word, i) => {
      scan(word, depth);
      const flag = /^--?([A-Za-z][\w-]*)$/.exec(word)?.[1];
      const next = words[i + 1];
      if (!flag || !next || next.startsWith("-")) return;
      if (isCredentialName(flag)) addCredential(next, depth + 1);
      else if (/^(u|user)$/.test(flag) && next.includes(":"))
        add(next.slice(next.indexOf(":") + 1));
    });
  };
  const scanJson = (value: unknown, key: string, depth: number) => {
    if (typeof value === "string") {
      if (isCredentialName(key)) addCredential(value, depth);
      else scan(value, depth);
    } else if (typeof value === "object" && value !== null && depth < 20)
      for (const [k, v] of Object.entries(value))
        scanJson(v, Array.isArray(value) ? key : k, depth + 1);
  };

  for (const [name, raw] of [...Object.entries(server.env), ...Object.entries(server.headers)]) {
    const value = expandEnv(raw, env, cwd);
    addCredential(value);
    // Every cookie, whatever its name.
    if (/cookie/i.test(name))
      for (const part of value.split(";")) add(part.slice(part.indexOf("=") + 1).trim());
  }
  for (const v of [server.command ?? "", server.url ?? "", ...server.args])
    for (const m of v.matchAll(ENV_REF)) {
      const name = (m[1] ?? m[3]) as string;
      if (HOST_VARIABLES.has(name) || PUBLIC_VARIABLES.has(name.toUpperCase())) continue;
      if (env[name] !== undefined) addCredential(env[name]);
      else if (m[2] && isCredentialName(name)) addCredential(m[2]);
    }
  // Some configurations put the arguments inside "command".
  scanWords(
    [...(server.command ?? "").split(/\s+/), ...server.args].map((w) => expandEnv(w, env, cwd)),
  );
  if (server.url) addUrlSecrets(expandEnv(server.url, env, cwd));

  function addUrlSecrets(text: string): void {
    if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) return;
    let u: URL;
    try {
      u = new URL(text);
    } catch {
      return; // an invalid URL is reported by the per-server checks
    }
    for (const part of [u.password, u.username]) {
      add(part);
      add(percentDecoded(part));
    }
    // What an HTTP client sends for them.
    if (u.password) addOne(`${percentDecoded(u.username)}:${percentDecoded(u.password)}`);
    for (const pair of u.search.slice(1).split("&")) {
      const at = pair.indexOf("=");
      if (at < 0) continue;
      const raw = pair.slice(at + 1);
      if (!isCredentialName(percentDecoded(pair.slice(0, at))) && !looksGenerated(raw)) continue;
      add(raw);
      add(percentDecoded(raw.replace(/\+/g, " ")));
    }
    for (const segment of u.pathname.split("/")) if (looksGenerated(segment)) add(segment);
  }
}
const HTML_ENTITIES: Record<string, string> = { "&": "amp", "<": "lt", ">": "gt", "'": "#39" };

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
  if (disabled) {
    // A disabled server is reported as skipped and never validated or
    // probed: errors inside its entry must not fail the check.
    const url = typeof raw["url"] === "string" ? raw["url"] : undefined;
    return {
      name,
      transport: url !== undefined || raw["type"] === "remote" ? "http" : "stdio",
      args: [],
      env: {},
      ...(url ? { url } : {}),
      headers: {},
      disabled,
    };
  }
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
  if (type !== undefined && !["stdio", "http", "sse", "streamable-http"].includes(type)) {
    findings.push(
      finding(
        "MCP003",
        `Server "${name}" has unknown transport type "${type}". Supported types: stdio, http, streamable-http, sse (diagnosed, not probed).`,
        name,
      ),
    );
  }
  if (url !== undefined || type === "http" || type === "sse" || type === "streamable-http") {
    if (!url)
      findings.push(finding("MCP003", `Remote server "${name}" is missing a url string.`, name));
    const headers = stringRecord(raw["headers"]);
    if (!headers)
      findings.push(finding("MCP003", `Server "${name}" headers must map names to strings.`, name));
    return {
      name,
      // SSE-only servers are diagnosed explicitly, never probed as if they
      // spoke Streamable HTTP.
      transport: type === "sse" ? "sse" : "http",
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
/**
 * Editor/host predefined variables (VS Code substitution variables). The
 * host supplies these at launch time, so they are never MCP006. The ones we
 * can resolve locally (workspaceFolder, workspaceFolderBasename, userHome,
 * pathSeparator, cwd) are expanded; the rest are left literal for the host.
 */
export const HOST_VARIABLES = new Set([
  "workspaceFolder",
  "workspaceFolderBasename",
  "fileWorkspaceFolder",
  "file",
  "relativeFile",
  "relativeFileDirname",
  "fileBasename",
  "fileBasenameNoExtension",
  "fileDirname",
  "fileExtname",
  "lineNumber",
  "selectedText",
  "execPath",
  "defaultBuildTask",
  "pathSeparator",
  "userHome",
  "cwd",
]);
export interface EnvRef {
  name: string;
  hasDefault: boolean;
  host?: boolean;
}
export function envRefs(value: string): EnvRef[] {
  const out: EnvRef[] = [];
  for (const m of value.matchAll(ENV_REF)) {
    const name = (m[1] ?? m[3]) as string;
    // ${env:workspaceFolder} is an explicit environment lookup, not the
    // host variable, so only the bare ${name} form counts as host-provided.
    const host = m[3] === undefined && !m[0].startsWith("${env:") && HOST_VARIABLES.has(name);
    out.push({
      name,
      hasDefault: m[2] !== undefined,
      ...(host ? { host: true } : {}),
    });
  }
  return out;
}
export function expandEnv(
  value: string,
  env: Record<string, string | undefined>,
  cwd?: string,
): string {
  return value.replace(
    ENV_REF,
    (all, a: string | undefined, def: string | undefined, b: string | undefined) => {
      const name = (a ?? b) as string;
      if (b === undefined && !all.startsWith("${env:") && HOST_VARIABLES.has(name)) {
        if (name === "workspaceFolder" || name === "cwd") return cwd ?? all;
        if (name === "workspaceFolderBasename") return cwd ? path.basename(cwd) : all;
        if (name === "userHome") return env["HOME"] ?? env["USERPROFILE"] ?? all;
        if (name === "pathSeparator") return path.sep;
        return all; // host-only value (file, selectedText, ...): leave literal
      }
      return env[name] ?? def ?? "";
    },
  );
}

export async function resolveExecutable(
  command: string,
  env: Record<string, string | undefined>,
  cwd: string,
  platform: NodeJS.Platform = process.platform,
): Promise<string | undefined> {
  // Windows variable names ignore case ("Path"), entries may be quoted.
  const variable = (name: string): string | undefined =>
    env[name] ??
    (platform === "win32"
      ? Object.entries(env).find(([key]) => key.toUpperCase() === name)?.[1]
      : undefined);
  const hasPath = command.includes("/") || command.includes("\\");
  let suffixes = [""];
  if (platform === "win32") {
    const exts = (variable("PATHEXT") ?? ".EXE;.CMD;.BAT")
      .toLowerCase()
      .split(";")
      .map((ext) => ext.trim())
      .filter(Boolean);
    // "npx.cmd" is complete as written; "npx" needs an extension, because the
    // extensionless file next to npx.cmd is a POSIX script.
    if (!exts.includes(path.extname(command).toLowerCase()))
      suffixes = hasPath ? [...exts, ""] : exts;
  }
  const bases = hasPath
    ? [path.resolve(cwd, command)]
    : (variable("PATH") ?? "")
        .split(path.delimiter)
        .map((dir) => (platform === "win32" ? dir.trim().replace(/^"(.*)"$/, "$1") : dir))
        .filter(Boolean)
        .map((dir) => path.join(dir, command));
  for (const base of bases) {
    for (const suffix of suffixes) {
      const candidate = base + suffix;
      try {
        await access(candidate, constants.X_OK);
        // A directory also passes X_OK, but it cannot be started.
        if ((await stat(candidate)).isFile()) return candidate;
      } catch {
        // try next candidate
      }
    }
  }
  return undefined;
}

function parseIpv4(host: string): [number, number, number, number] | undefined {
  // Single-integer forms (2130706433, 0x7f000001) are normalized by the URL
  // parser before they reach us, but classify them too for direct callers.
  if (/^(?:0x[0-9a-f]+|\d+)$/.test(host)) {
    const n = Number(host);
    if (Number.isInteger(n) && n >= 0 && n <= 0xffffffff)
      return [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
    return undefined;
  }
  const parts = host.split(".");
  if (parts.length !== 4) return undefined;
  const nums = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : NaN));
  if (nums.some((p) => !Number.isInteger(p) || p > 255)) return undefined;
  return nums as [number, number, number, number];
}
function isPrivateIpv4([a, b, c]: [number, number, number, number]): boolean {
  return (
    a === 0 || // 0.0.0.0/8 "this host"
    a === 10 || // private
    a === 127 || // loopback
    (a === 100 && b >= 64 && b <= 127) || // 100.64.0.0/10 CGNAT
    (a === 169 && b === 254) || // link-local, incl. cloud metadata 169.254.169.254
    (a === 172 && b >= 16 && b <= 31) || // private
    (a === 192 && b === 0 && c === 0) || // 192.0.0.0/24 IETF special registry
    (a === 192 && b === 0 && c === 2) || // TEST-NET-1
    (a === 192 && b === 88 && c === 99) || // 6to4 relay (deprecated)
    (a === 192 && b === 168) || // private
    (a === 198 && (b === 18 || b === 19)) || // benchmarking
    (a === 198 && b === 51 && c === 100) || // TEST-NET-2
    (a === 203 && b === 0 && c === 113) || // TEST-NET-3
    a >= 224 // multicast + reserved + broadcast
  );
}
function parseIpv6(host: string): number[] | undefined {
  let h = host.split("%")[0] as string; // strip zone id
  const v4Tail = /(\d{1,3}(?:\.\d{1,3}){3})$/.exec(h);
  let tail: number[] = [];
  if (v4Tail) {
    const v4 = parseIpv4(v4Tail[1] as string);
    if (!v4) return undefined;
    tail = [(v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]];
    h = h.slice(0, h.length - (v4Tail[1] as string).length);
    if (h.endsWith(":") && !h.endsWith("::")) h = h.slice(0, -1);
    if (h === "") h = "::";
  }
  const halves = h.split("::");
  if (halves.length > 2) return undefined;
  const parseHalf = (s: string): number[] | undefined => {
    if (s === "") return [];
    const groups = s.split(":").map((g) => (/^[0-9a-f]{1,4}$/.test(g) ? parseInt(g, 16) : NaN));
    return groups.some((g) => Number.isNaN(g)) ? undefined : groups;
  };
  const left = parseHalf(halves[0] as string);
  const right = halves.length === 2 ? parseHalf(halves[1] as string) : [];
  if (!left || !right) return undefined;
  const total = left.length + right.length + tail.length;
  if (halves.length === 1 && total !== 8) return undefined;
  if (total > 8) return undefined;
  return [...left, ...Array(8 - total).fill(0), ...right, ...tail];
}
function embeddedIpv4(groups: number[], at: number): [number, number, number, number] {
  const hi = groups[at] as number;
  const lo = groups[at + 1] as number;
  return [(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff];
}
/**
 * Policy: an IPv6 address is public only inside 2000::/3, the one block IANA
 * assigns global unicast addresses from, and only when it is not in a
 * special-purpose block there. Everything else is not public, including
 * deprecated ranges (fec0::/10 site-local, ::/96 IPv4-compatible) and ranges
 * nobody has assigned, so a range that is given a local meaning later is
 * already blocked. Two prefixes outside 2000::/3 lead to IPv4 destinations
 * and are classified by the address they embed.
 * https://www.iana.org/assignments/ipv6-address-space
 * https://www.iana.org/assignments/iana-ipv6-special-registry
 */
function isPrivateIpv6(groups: number[]): boolean {
  const g = groups;
  const is = (...prefix: number[]) => prefix.every((v, i) => g[i] === v);
  const g0 = g[0] as number;
  const g1 = g[1] as number;
  if (is(0, 0, 0, 0, 0, 0xffff)) return isPrivateIpv4(embeddedIpv4(g, 6)); // IPv4-mapped
  if (is(0x64, 0xff9b, 0, 0, 0, 0)) return isPrivateIpv4(embeddedIpv4(g, 6)); // NAT64
  // 2d00:: to 3fff:: is reserved: IANA has assigned nothing there.
  if (g0 < 0x2000 || g0 > 0x2cff) return true;
  if (g0 === 0x2002) return isPrivateIpv4(embeddedIpv4(g, 1)); // 6to4
  if (g0 === 0x2001 && g1 < 0x0200) {
    // 2001::/23 is not globally reachable except for these entries. ORCHIDv2
    // (2001:20::/28) is left out on purpose: its addresses are identifiers,
    // nothing can be reached at them. So is Teredo (2001::/32).
    return !(
      (is(0x2001, 1, 0, 0, 0, 0, 0) && [1, 2, 3].includes(g[7] as number)) || // anycast services
      g1 === 0x0003 || // AMT
      is(0x2001, 4, 0x0112) || // AS112
      (g1 & 0xfff0) === 0x0030 // drone remote ID
    );
  }
  if (is(0x2001, 0x0db8)) return true; // documentation
  // ISATAP: the last 32 bits are the IPv4 address of the host.
  if ((g[4] === 0 || g[4] === 0x200) && g[5] === 0x5efe) return isPrivateIpv4(embeddedIpv4(g, 6));
  return false;
}
/**
 * True for loopback/private/link-local/reserved destinations and local
 * hostnames (localhost, *.localhost, *.local, *.internal). Ordinary
 * hostnames are never classified by prefix: fc.example.com is public.
 * Hostnames that merely resolve to private addresses are caught separately
 * by validateHttpDestination() at probe time.
 */
export function isPrivateHost(hostname: string): boolean {
  const h = hostname
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/, "");
  if (
    h === "localhost" ||
    h.endsWith(".localhost") ||
    h.endsWith(".local") ||
    h.endsWith(".internal")
  )
    return true;
  const v4 = parseIpv4(h);
  if (v4) return isPrivateIpv4(v4);
  if (h.includes(":")) {
    const v6 = parseIpv6(h);
    // An unparseable colon host is not a valid destination; fail closed.
    return v6 ? isPrivateIpv6(v6) : true;
  }
  return false;
}

export type DestinationVerdict =
  | { ok: true }
  | { ok: false; reason: "private-host" | "private-dns" | "dns-failed"; detail: string };
/**
 * Validate an HTTP destination before probing: literal/name check first,
 * then resolve the hostname and block if ANY returned address is private
 * (mixed public+private answers are a rebinding signal). Note the residual
 * TOCTOU limit documented in docs/SECURITY.md: the fetch re-resolves, so a
 * hostile authoritative server with a zero TTL could still rebind between
 * this check and the connection; pinning the checked IP would break TLS
 * SNI/certificate validation and Host routing with the SDK transport.
 */
export async function validateHttpDestination(
  url: URL,
  options: {
    allowLocal?: boolean;
    resolveHost?: (hostname: string) => Promise<string[]>;
  } = {},
): Promise<DestinationVerdict> {
  if (options.allowLocal) return { ok: true };
  const hostname = url.hostname.replace(/^\[|\]$/g, "");
  if (isPrivateHost(hostname)) return { ok: false, reason: "private-host", detail: hostname };
  if (isIP(hostname)) return { ok: true }; // public IP literal, nothing to resolve
  const resolve =
    options.resolveHost ??
    (async (name: string) =>
      (await lookup(name, { all: true, verbatim: true })).map((a) => a.address));
  let addresses: string[];
  try {
    addresses = await resolve(hostname);
  } catch {
    return { ok: false, reason: "dns-failed", detail: hostname };
  }
  // Fail closed: an empty answer, or any answer that is not a valid IP
  // literal, cannot be validated as public and must not be treated as safe.
  if (addresses.length === 0)
    return { ok: false, reason: "dns-failed", detail: `${hostname} -> (no addresses)` };
  const invalid = addresses.find((a) => !isIP(a));
  if (invalid) return { ok: false, reason: "dns-failed", detail: `${hostname} -> ${invalid}` };
  const bad = addresses.find((a) => isPrivateHost(a));
  if (bad) return { ok: false, reason: "private-dns", detail: `${hostname} -> ${bad}` };
  return { ok: true };
}

const DISCOVERY = [
  ".mcp.json",
  path.join(".cursor", "mcp.json"),
  path.join(".vscode", "mcp.json"),
  "opencode.json",
  "mcp.json",
];

async function withTimeout<T>(p: Promise<T>, ms: number, signal?: AbortSignal): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  let onAbort: (() => void) | undefined;
  const timeout = new Promise<never>((_res, rej) => {
    // Clamp: setTimeout overflows above 2^31-1 and would fire immediately.
    timer = setTimeout(() => rej(new Error("__timeout__")), Math.min(ms, 2147483647));
    onAbort = () => rej(new Error("__aborted__"));
    if (signal?.aborted) onAbort();
    else signal?.addEventListener("abort", onAbort, { once: true });
  });
  try {
    return await Promise.race([p, timeout]);
  } finally {
    if (timer) clearTimeout(timer);
    if (onAbort) signal?.removeEventListener("abort", onAbort);
  }
}
/** Resolve after ms at the latest, whatever p does; never rejects. */
async function bounded(p: Promise<unknown>, ms: number): Promise<void> {
  let timer: NodeJS.Timeout | undefined;
  try {
    await Promise.race([
      p.catch(() => undefined),
      new Promise<void>((res) => {
        timer = setTimeout(res, ms);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}
function httpStatusOf(err: unknown): number | undefined {
  if (typeof err === "object" && err !== null) {
    const e = err as { status?: unknown; data?: { status?: unknown }; name?: unknown };
    for (const status of [e.status, e.data?.status])
      if (typeof status === "number" && status >= 100 && status <= 599) return status;
    // The SDK raises UnauthorizedError (no status field) for HTTP 401.
    if (e.name === "UnauthorizedError") return 401;
  }
  const message = err instanceof Error ? err.message : String(err);
  if (/authentication failed/i.test(message)) return 401;
  const m = /\bHTTP (\d{3})\b/.exec(message) ?? /\bstatus (\d{3})\b/i.exec(message);
  return m ? Number(m[1]) : undefined;
}

async function probeServer(
  server: ServerConfig,
  opts: Required<Pick<CheckOptions, "timeoutMs" | "allowLocal">> & {
    env: Record<string, string | undefined>;
    cwd: string;
    secrets: Set<string>;
    verbose: boolean;
    signal?: AbortSignal;
    resolveHost?: (hostname: string) => Promise<string[]>;
  },
  checks: CheckLine[],
  findings: Finding[],
): Promise<void> {
  // An empty logger discards SDK diagnostics: nothing the SDK prints may
  // contaminate stdout (JSON output) or leak to the terminal unredacted.
  const client = new Client({ name: TOOL_NAME, version: VERSION }, { logger: {} });
  let transport: StdioClientTransport | StreamableHTTPClientTransport | undefined;
  let stderrTail = "";
  let stderrCut = false;
  // Keeps a character whole when its bytes arrive in two chunks.
  const decoder = new StringDecoder("utf8");
  let probeFailed = false;
  let processes: ServerProcesses | undefined;
  try {
    if (server.transport === "stdio") {
      const expandedEnv: Record<string, string> = { ...getDefaultEnvironment() };
      for (const [k, v] of Object.entries(server.env))
        expandedEnv[k] = expandEnv(v, opts.env, opts.cwd);
      processes = new ServerProcesses(() =>
        transport instanceof StdioClientTransport ? transport.pid : null,
      );
      expandedEnv[PROBE_MARKER] = processes.id;
      transport = new StdioClientTransport({
        command: expandEnv(server.command as string, opts.env, opts.cwd),
        args: server.args.map((a) => expandEnv(a, opts.env, opts.cwd)),
        env: expandedEnv,
        stderr: "pipe",
        cwd: opts.cwd,
        maxBufferSize: 1024 * 1024,
      });
      transport.stderr?.on("data", (chunk: Buffer) => {
        const all = stderrTail + decoder.write(chunk);
        if (all.length > 4096) stderrCut = true;
        stderrTail = all.slice(-4096);
      });
    } else {
      const url = new URL(expandEnv(server.url as string, opts.env, opts.cwd));
      let verdict: DestinationVerdict;
      try {
        verdict = await withTimeout(
          validateHttpDestination(url, {
            allowLocal: opts.allowLocal,
            ...(opts.resolveHost ? { resolveHost: opts.resolveHost } : {}),
          }),
          opts.timeoutMs,
          opts.signal,
        );
      } catch {
        if (opts.signal?.aborted) {
          checks.push({ server: server.name, label: "MCP initialization", status: "skip" });
          checks.push({ server: server.name, label: "Tools listed", status: "skip" });
          return;
        }
        verdict = {
          ok: false,
          reason: "dns-failed",
          detail: `${url.hostname}: lookup timed out after ${opts.timeoutMs}ms`,
        };
      }
      if (!verdict.ok) {
        probeFailed = verdict.reason === "dns-failed";
        findings.push(
          verdict.reason === "dns-failed"
            ? finding(
                "MCP009",
                `Server "${server.name}" hostname could not be resolved (${verdict.detail}); connection not attempted.`,
                server.name,
              )
            : finding(
                "MCP011",
                `Server "${server.name}" points at a private/local address (${verdict.detail}); connection blocked. Pass --allow-local to probe it intentionally.`,
                server.name,
              ),
        );
        checks.push({
          server: server.name,
          label: "MCP initialization",
          status: verdict.reason === "dns-failed" ? "fail" : "skip",
        });
        checks.push({ server: server.name, label: "Tools listed", status: "skip" });
        return;
      }
      const headers: Record<string, string> = {};
      for (const [k, v] of Object.entries(server.headers))
        headers[k] = expandEnv(v, opts.env, opts.cwd);
      transport = new StreamableHTTPClientTransport(url, { requestInit: { headers } });
    }
    try {
      const connecting = client.connect(transport);
      processes?.capture();
      await withTimeout(connecting, opts.timeoutMs, opts.signal);
    } catch (err) {
      probeFailed = true;
      if (opts.signal?.aborted) {
        checks.push({ server: server.name, label: "MCP initialization", status: "skip" });
        checks.push({ server: server.name, label: "Tools listed", status: "skip" });
        return;
      }
      const isTimeout = err instanceof Error && err.message === "__timeout__";
      const status = httpStatusOf(err);
      // When the 4 KiB cap cut the output, its first line may start in the
      // middle of a secret, which no exact match would catch: drop that line.
      // Redact before picking lines so multi-line secrets still match.
      const cut = stderrTail.indexOf("\n");
      const stderrText = !stderrCut ? stderrTail : cut < 0 ? "" : stderrTail.slice(cut + 1);
      const stderrDetail = stderrText
        ? redactSecrets(dropPartialSecret(stderrText, opts.secrets), opts.secrets)
            .trim()
            .split("\n")
            .slice(-2)
            .join(" ")
        : stderrCut
          ? "(stderr omitted: one line longer than 4 KiB)"
          : "";
      // A remote server's error body is untrusted content (HTML pages,
      // arbitrary text): only the HTTP status is reported unless --verbose.
      const remote = server.transport !== "stdio";
      const errDetail =
        isTimeout || stderrDetail || (remote && !opts.verbose)
          ? ""
          : err instanceof Error
            ? err.message
            : "";
      const detail = redactSecrets(stderrDetail || errDetail, opts.secrets).slice(0, 200);
      findings.push(
        finding(
          isTimeout ? "MCP008" : "MCP009",
          `Server "${server.name}" ${isTimeout ? `did not initialize within ${opts.timeoutMs}ms` : "failed MCP initialization"}${status ? ` (HTTP ${status})` : ""}${detail ? `: ${detail}` : ""}.`,
          server.name,
        ),
      );
      checks.push({ server: server.name, label: "MCP initialization", status: "fail" });
      checks.push({ server: server.name, label: "Tools listed", status: "skip" });
      return;
    }
    checks.push({ server: server.name, label: "MCP initialization", status: "pass" });
    if (!client.getServerCapabilities()?.tools) {
      // No tools capability: tools/list would only produce an SDK error.
      // Report the skip instead of calling it.
      checks.push({
        server: server.name,
        label: "Tools listed (server does not advertise tools)",
        status: "skip",
      });
      return;
    }
    try {
      const { tools } = await withTimeout(client.listTools(), opts.timeoutMs, opts.signal);
      checks.push({ server: server.name, label: `Tools listed (${tools.length})`, status: "pass" });
    } catch (err) {
      probeFailed = true;
      if (opts.signal?.aborted) {
        checks.push({ server: server.name, label: "Tools listed", status: "skip" });
        return;
      }
      const status = httpStatusOf(err);
      findings.push(
        finding(
          "MCP010",
          `Server "${server.name}" initialized but tools/list failed${status ? ` (HTTP ${status})` : ""}.`,
          server.name,
        ),
      );
      checks.push({ server: server.name, label: "Tools listed", status: "fail" });
    }
  } finally {
    try {
      if (probeFailed) {
        // Failed or hung server: end the whole tree now instead of waiting
        // out the SDK transport's multi-second close escalation.
        await processes?.terminate();
        await bounded(client.close(), 300);
        await bounded(transport?.close() ?? Promise.resolve(), 300);
      } else {
        processes?.hasSurvivors(); // sample the tree while the server is its root
        await bounded(client.close(), 500);
        await bounded(transport?.close() ?? Promise.resolve(), 500);
        if (processes?.hasSurvivors()) await processes.terminate();
      }
    } finally {
      processes?.dispose();
    }
  }
}

export async function checkConfig(options: CheckOptions = {}): Promise<CheckResult> {
  const cwd = options.cwd ?? process.cwd();
  const env = options.env ?? process.env;
  const timeoutMs = options.timeoutMs ?? 10000;
  const connection: CheckResult["connection"] =
    options.connect === false
      ? "disabled"
      : options.connect === true || options.configPath
        ? "authorized"
        : "not-authorized";
  const notes: string[] = [];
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
  // Exact secret values from the configuration (env/header values, URL
  // userinfo). Collected after parsing; every string in the result is
  // scrubbed against them so JSON and terminal output cannot echo a secret
  // a server printed to stderr or embedded in an error.
  const secrets = new Set<string>();
  let enabledServers = 0;
  const verifiedServers = () =>
    new Set(
      checks
        .filter((c) => c.label === "MCP initialization" && c.status === "pass" && c.server)
        .map((c) => c.server),
    ).size;
  const finish = (format: string, servers: string[]): CheckResult => {
    // One line each: a newline in a server name or an error message could
    // otherwise add fake "[PASS]" lines to the report, and so could a run of
    // spaces that the terminal wraps.
    const clean = (s: string) => redactSecrets(s, secrets).replace(/\s+/g, " ");
    return {
      tool: TOOL_NAME,
      version: VERSION,
      configFile: clean(display),
      format,
      servers: servers.map(clean),
      summary: {
        passed: checks.filter((c) => c.status === "pass").length,
        failed: checks.filter((c) => c.status === "fail").length,
        skipped: checks.filter((c) => c.status === "skip").length,
        connectivity: {
          verified: verifiedServers(),
          notVerified: Math.max(0, enabledServers - verifiedServers()),
        },
      },
      connection,
      notes: notes.map(clean),
      checks: checks.map((c) => ({
        ...(c.server ? { server: clean(c.server) } : {}),
        label: clean(c.label),
        status: c.status,
      })),
      findings: findings.map((f) => ({
        code: f.code,
        severity: f.severity,
        ...(f.server ? { server: clean(f.server) } : {}),
        message: clean(f.message),
        remediation: clean(f.remediation),
      })),
    };
  };
  if (!configPath) {
    findings.push(
      finding("MCP001", `No MCP configuration found. Looked for: ${DISCOVERY.join(", ")}.`),
    );
    checks.push({ label: "Configuration file found", status: "fail" });
    return finish("unknown", []);
  }
  try {
    await lstat(configPath);
  } catch {
    findings.push(finding("MCP001", `Configuration file not found: ${display}.`));
    checks.push({ label: "Configuration file found", status: "fail" });
    return finish("unknown", []);
  }
  // Reject directories, FIFOs, sockets and devices before opening: reading
  // a FIFO would block forever, a directory throws a raw stack trace.
  let fileStat;
  try {
    fileStat = await stat(configPath);
  } catch {
    findings.push(finding("MCP001", `Configuration file not found: ${display}.`));
    checks.push({ label: "Configuration file found", status: "fail" });
    return finish("unknown", []);
  }
  if (!fileStat.isFile()) {
    const kind = fileStat.isDirectory()
      ? "a directory"
      : fileStat.isFIFO()
        ? "a FIFO"
        : "not a regular file";
    findings.push(
      finding("MCP001", `Configuration path is ${kind}, not a readable file: ${display}.`),
    );
    checks.push({ label: "Configuration file found", status: "fail" });
    return finish("unknown", []);
  }
  // Symlink escape: a path that lexically sits inside the working directory
  // but resolves outside it (symlinked file OR symlinked parent directory)
  // is flagged, and fatal under --strict. An explicitly passed path outside
  // the working directory is the user's own choice and is allowed.
  const lexicalRel = path.relative(cwd, configPath);
  const lexicallyInside = !lexicalRel.startsWith("..") && !path.isAbsolute(lexicalRel);
  if (lexicallyInside) {
    try {
      const [realFile, realCwd] = await Promise.all([realpath(configPath), realpath(cwd)]);
      const realRel = path.relative(realCwd, realFile);
      if (realRel.startsWith("..") || path.isAbsolute(realRel)) {
        findings.push(
          finding(
            "MCP011",
            `Configuration path resolves outside the working directory through a symlink: ${display}.`,
          ),
        );
        if (options.strict) {
          checks.push({ label: "Configuration path safe", status: "fail" });
          return finish("unknown", []);
        }
      }
    } catch {
      // realpath failure surfaces as a read error below
    }
  }
  let text: string;
  try {
    text = await readFile(configPath, "utf8");
  } catch {
    findings.push(finding("MCP001", `Configuration file could not be read: ${display}.`));
    checks.push({ label: "Configuration file found", status: "fail" });
    return finish("unknown", []);
  }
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
    collectSecrets(server, env, cwd, secrets);
  }
  enabledServers = parsed.servers.filter((s) => !s.disabled).length;
  if (connection === "not-authorized" && enabledServers > 0) {
    notes.push(
      `Servers were not started or contacted: the configuration was discovered automatically (${display}). Starting a stdio server runs the command written in that file. Re-run with --connect, or pass --config explicitly, to probe them.`,
    );
  } else if (connection === "disabled" && enabledServers > 0) {
    notes.push(
      "Servers were not started or contacted (--no-connect): connectivity was not verified.",
    );
  }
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
        if (!ref.host && !ref.hasDefault && env[ref.name] === undefined) missing.add(ref.name);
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
    let destinationBlocked = false;
    if (server.transport === "stdio" && server.command) {
      const resolved = await resolveExecutable(expandEnv(server.command, env, cwd), env, cwd);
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
    if ((server.transport === "http" || server.transport === "sse") && server.url) {
      try {
        const url = new URL(expandEnv(server.url, env, cwd));
        checks.push({ server: server.name, label: "URL valid", status: "pass" });
        // Literal/name private destinations are flagged statically, so
        // --no-connect reports them too. DNS answers are checked at probe
        // time in validateHttpDestination (no network under --no-connect).
        if (isPrivateHost(url.hostname) && !options.allowLocal) {
          destinationBlocked = true;
          findings.push(
            finding(
              "MCP011",
              `Server "${server.name}" points at a private/local address (${url.hostname}); connection blocked. Pass --allow-local to probe it intentionally.`,
              server.name,
            ),
          );
        }
      } catch {
        findings.push(
          finding("MCP003", `Server "${server.name}" url is not a valid URL.`, server.name),
        );
        checks.push({ server: server.name, label: "URL valid", status: "fail" });
        staticOk = false;
      }
    }
    if (server.transport === "sse") {
      findings.push(
        finding(
          "MCP012",
          `Server "${server.name}" uses the SSE transport, which mcp-wiring does not probe (Streamable HTTP only). Configuration was validated statically; connectivity was not tested.`,
          server.name,
          "warning",
        ),
      );
      checks.push({ server: server.name, label: "MCP initialization", status: "skip" });
      checks.push({ server: server.name, label: "Tools listed", status: "skip" });
      continue;
    }
    if (!staticOk || destinationBlocked || connection !== "authorized" || options.signal?.aborted) {
      checks.push({ server: server.name, label: "MCP initialization", status: "skip" });
      checks.push({ server: server.name, label: "Tools listed", status: "skip" });
      continue;
    }
    await probeServer(
      server,
      {
        timeoutMs,
        allowLocal: options.allowLocal ?? false,
        env,
        cwd,
        secrets,
        verbose: options.verbose ?? false,
        ...(options.resolveHost ? { resolveHost: options.resolveHost } : {}),
        ...(options.signal ? { signal: options.signal } : {}),
      },
      checks,
      findings,
    );
  }
  if (options.signal?.aborted)
    notes.push(
      "The check was interrupted: connectivity was not verified for the remaining servers.",
    );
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
  lines.push(paint("1", "mcp-wiring"));
  lines.push("Configuration");
  lines.push(`  File: ${redact(result.configFile)}`);
  lines.push(`  Format: ${result.format}`);
  lines.push(`  Servers found: ${result.servers.length}`);
  let current: string | undefined;
  for (const check of result.checks) {
    if (check.server && check.server !== current) {
      current = check.server;
      lines.push(`Server: ${redact(current)}`);
    }
    const tag =
      check.status === "pass"
        ? paint("32", "[PASS]")
        : check.status === "fail"
          ? paint("31", "[FAIL]")
          : paint("33", "[SKIP]");
    lines.push(`  ${tag} ${redact(check.label)}`);
  }
  lines.push("Result");
  lines.push(`  ${result.summary.passed} checks passed`);
  lines.push(`  ${result.findings.length} issue(s) found`);
  lines.push(`  ${result.summary.skipped} checks skipped`);
  // Tolerate results built by older callers without the connectivity fields.
  const { verified, notVerified } = result.summary.connectivity ?? { verified: 0, notVerified: 0 };
  if (verified + notVerified > 0)
    lines.push(
      notVerified === 0
        ? `  Connectivity verified for all ${verified} enabled server(s)`
        : `  Connectivity NOT verified for ${notVerified} of ${verified + notVerified} enabled server(s)`,
    );
  for (const note of result.notes ?? []) {
    lines.push("");
    lines.push(`Note: ${redact(note)}`);
  }
  for (const f of result.findings) {
    lines.push("");
    lines.push(`${f.code}  ${(DIAGNOSTICS[f.code] as DiagnosticInfo).title}`);
    lines.push(redact(f.message));
    lines.push("Suggested fix:");
    lines.push(redact(f.remediation));
  }
  return lines.join("\n");
}
