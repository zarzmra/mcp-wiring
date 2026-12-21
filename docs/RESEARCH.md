# Research — mcp-wiring

Verified 2026-12-21. The product name `mcp-wiring` was approved by the
owner on 2026-12-21 after checking GitHub, npm, and general search for
conflicting projects; several existing tools collided with the original
working title.

## Existing tools

| Tool                        | Official URL                                                           | What it does                                                                                                                                            | Verified limitation / gap we address                                                                                                                                                                                                                                            |
| --------------------------- | ---------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| MCP Inspector               | https://github.com/modelcontextprotocol/inspector                      | Interactive inspection and manual testing of MCP servers (tools, prompts, resources).                                                                   | It is an interactive inspector, not a guided configuration diagnostic: it does not validate client config files across Claude/Cursor/VS Code/OpenCode formats, resolve executables/PATH, check missing env references, or emit stable diagnostic codes with remediation for CI. |
| MCP TypeScript SDK (client) | https://github.com/modelcontextprotocol/typescript-sdk                 | Official client implementation: `Client`, `StdioClientTransport`, `StreamableHTTPClientTransport`.                                                      | Library, not a diagnostic CLI. We reuse it instead of implementing the protocol.                                                                                                                                                                                                |
| MCP specification/docs      | https://modelcontextprotocol.io/                                       | Protocol, transports, initialization, tools/list.                                                                                                       | Documentation only.                                                                                                                                                                                                                                                             |
| Claude Code MCP docs        | https://code.claude.com/docs/en/mcp                                    | `.mcp.json` project config, `mcpServers`, `${VAR}` / `${VAR:-default}` expansion.                                                                       | Client-specific.                                                                                                                                                                                                                                                                |
| Cursor MCP docs             | https://cursor.com/docs/context/mcp                                    | `.cursor/mcp.json`, `mcpServers`, `${env:NAME}` interpolation.                                                                                          | Client-specific.                                                                                                                                                                                                                                                                |
| VS Code MCP reference       | https://code.visualstudio.com/docs/copilot/reference/mcp-configuration | `.vscode/mcp.json` with top-level `servers`, `type: stdio/http/sse`; newer Copilot files use `mcpServers`.                                              | Client-specific; two shapes exist, so we parse both and label the format.                                                                                                                                                                                                       |
| OpenCode MCP docs           | https://opencode.ai/docs/mcp-servers                                   | `opencode.json` `mcp.servers` (v2; v1 used names directly under `mcp`), local `command` array + `environment`, remote `url`, `{env:NAME}` substitution. | Client-specific; we parse both v1 and v2 shapes.                                                                                                                                                                                                                                |

## What we reuse

- `@modelcontextprotocol/client` 2.6.0 (Apache-2.0, Node >=20): initialization
  handshake and `tools/list`. We never call tools.
- `commander` 15.1.0 (MIT) for CLI parsing.

## What we implement ourselves (the added value)

- Cross-client config discovery and parsing with format labeling
  (mcpServers / VS Code servers / OpenCode v1+v2), instead of assuming one schema.
- Pre-flight static diagnostics before spawning anything: missing file, invalid
  JSON with line/column, missing command, unresolvable executable (PATH vs path),
  missing env references (names only), malformed args, unsafe symlink/private
  HTTP destination.
- Stable diagnostic codes MCP001–MCP012 with `explain`, terminal + JSON output,
  and exit codes suitable for CI.
- Bounded probing: timeout, stderr tail cap (4 KiB), redaction, process cleanup,
  no `shell: true`, private HTTP destinations blocked unless `--allow-local`.

## Where this product must NOT compete

- Not an inspector/playground: no tool invocation, no prompt/resource browsing,
  no web UI. That is MCP Inspector's job.
- Not a protocol implementation: the official SDK owns the wire format.
- Not a config editor/installer for clients.

## Dependencies selected / discarded

Selected (versions verified on npm 2026-12-21, engines checked):
`@modelcontextprotocol/client@2.6.0`, `commander@15.1.0`; dev: `typescript@6.0.3` (7.1.2 verified on npm but rejected: typescript-eslint@8.76.0 peer range is >=4.8.4 <6.1.0),
`vitest@5.1.2`, `@vitest/coverage-v8@5.1.2`, `eslint@10.17.0`, `@eslint/js@10.0.1`,
`typescript-eslint@8.76.0`, `prettier@3.10.3`, `@types/node@26.6.12`.
Discarded: `@modelcontextprotocol/sdk@1.32.3` (v1 API; must not be mixed with v2),
hand-rolled JSON-RPC (duplicates the SDK), a `which` package (Node `fs.access`

- PATH scan is sufficient), chalk (NO_COLOR/TTY handling is a few lines).
