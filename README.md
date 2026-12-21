# mcp-wiring

Diagnose MCP server configuration, startup, and protocol connectivity issues from your terminal.

## Problem

You configured an MCP server in Claude Code, Cursor, VS Code, or OpenCode and it
does not start, does not connect, or shows no tools. The client usually gives you
one vague error.

## Solution

One local command that validates the configuration file, resolves executables and
environment references, then probes each enabled server with the official MCP
client SDK (initialize + `tools/list` only — it never executes tools) and reports
stable diagnostic codes with a suggested fix.

## Features

- Discovers `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `opencode.json`, `mcp.json`, or takes `--config`.
- Parses `mcpServers` (Claude Code/Desktop, Cursor, generic), VS Code `servers`, and OpenCode `mcp` (v1 and v2 shapes), labeling the detected format.
- Static checks: invalid JSON (line/column), missing command, unresolvable executable, missing env references (names only, never values), malformed args.
- Live probe with timeout and whole-process-tree cleanup; hanging servers
  and the children they spawn are terminated.
- Private/local HTTP destinations (including cloud metadata addresses and
  hostnames that resolve to private addresses) are blocked unless you pass
  `--allow-local`.
- Terminal and JSON output, `explain <code>`, CI-friendly exit codes.
- Respects `NO_COLOR`; no emojis, no banners, no telemetry, nothing transmitted.

## Installation

Requires Node.js 24+.

The npm package is not published yet. After its first public release, install the CLI globally:

```sh
npm install --global @zarzmra/mcp-wiring
mcp-wiring --help
```

To run from a source checkout instead:

```sh
pnpm install --frozen-lockfile
pnpm build
node dist/cli.js --help
```

## Quick start

```sh
node dist/cli.js check
node dist/cli.js check --config ./.mcp.json
node dist/cli.js check --format json
node dist/cli.js check --strict --timeout 5000
node dist/cli.js check --no-connect   # validate configuration only
node dist/cli.js explain MCP005
```

## Usage

`check` options: `--config <path>`, `--format terminal|json`, `--strict`
(warnings become errors), `--timeout <ms>`, `--allow-local`, `--no-connect`.

Exit codes: `0` no errors, `1` diagnostic errors found, `2` invalid CLI usage.

## Examples

`examples/valid-config.json` probes `examples/local-mcp-server.mjs`, a local
server with no network or package downloads; run it from the repository root:

```sh
node dist/cli.js check --config examples/valid-config.json
```

See also `examples/invalid-json.json` and `examples/missing-command.json`.

## Output

```text
mcp-wiring
Configuration
  File: .mcp.json
  Format: mcpServers
  Servers found: 1
  [PASS] Configuration parsed
Server: fake
  [PASS] Environment validated
  [PASS] Command resolved
  [PASS] MCP initialization
  [PASS] Tools listed (1)
Result
  5 checks passed
  0 issue(s) found
  0 checks skipped
```

## Configuration

Supported shapes are documented in `docs/CONFIGURATION-SUPPORT.md`; diagnostic
codes in `docs/DIAGNOSTICS.md`.

## Security

Servers are started with argument arrays, never through a shell. Environment
values and headers are never printed; stderr, error messages, and both
output formats are redacted. The DNS destination check has a documented
TOCTOU limit. See `docs/SECURITY.md`.

## Supported environments

Node.js 24+. The current GitHub Actions matrix has passed on Ubuntu, macOS,
and Windows with Node.js 24; each job runs the frozen-lockfile install, full
check, and coverage suite. `--allow-local` disables the private-destination
protection entirely — only use it for destinations you control. mcp-wiring
is not a sandbox against a malicious configuration (see the DNS TOCTOU limit
in `docs/SECURITY.md`).

## Limitations

- JSON only; JSONC comments/trailing commas are reported as invalid JSON.
- SSE-only remote servers are not probed (Streamable HTTP only); they are
  validated statically and reported with MCP012 as a warning.
- It diagnoses; it does not edit configuration or invoke tools. For interactive
  inspection use MCP Inspector.

## Development

```sh
pnpm install --frozen-lockfile
pnpm check
pnpm coverage
```

## Testing

Vitest suite with a controlled local fake MCP server (ok / hang / fail-init /
fail-tools / no-tools / leak / spawn-hang modes), a symlink bin test, and
audit regression tests. No external servers are contacted; DNS checks use an
injected resolver.

## Contributing

See `CONTRIBUTING.md`.

## License

MIT, Copyright (c) 2026 zarzmra.

## Other zarzmra developer tools

- [mcp-wiring](https://github.com/zarzmra/mcp-wiring) — diagnose, validate and troubleshoot Model Context Protocol server configurations.
- [permission-surface](https://github.com/zarzmra/permission-surface) — audit local AI-agent permissions, configuration risks and exposed secrets.
- [touched-tests](https://github.com/zarzmra/touched-tests) — run the tests affected by your Git changes.
