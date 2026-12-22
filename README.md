# mcp-wiring

[![License:MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)[![TypeScript](https://img.shields.io/badge/TypeScript-3178C6.svg)](https://www.typescriptlang.org/)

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
- Live probe with timeout and whole-process-tree cleanup; hanging servers and the children they spawn are terminated.
- Private/local HTTP destinations (including cloud metadata addresses and hostnames that resolve to private addresses) are blocked unless you pass `--allow-local`.
- Terminal and JSON output, `explain <code>`, CI-friendly exit codes.
- Respects `NO_COLOR`; no banners, no telemetry, nothing transmitted.

## Requirements

Node.js 24 or newer.

## Run without installing

The package is published on npm. Run it directly with `npx`; no global
installation or project dependency is required:

```sh
npx --yes @zarzmra/mcp-wiring check --no-connect
npx --yes @zarzmra/mcp-wiring check --connect
npx --yes @zarzmra/mcp-wiring check --format json
npx --yes @zarzmra/mcp-wiring explain MCP005
```

`npx` downloads the published package into npm's cache and executes its
`mcp-wiring` command.

### Published version

| Where                 | Version                                    |
| --------------------- | ------------------------------------------ |
| npm (`latest`)        | `0.1.0`, published 2026-12-21              |
| `package.json` (main) | `0.1.1`, not published to npm at this time |

Check the registry for the current value: `npm view @zarzmra/mcp-wiring version`.

`0.1.0` has every command and option documented here. `0.1.1` declares a
dedicated executable file (`bin/mcp-wiring.js`), closes several gaps in secret
redaction, and stops the probed server when the CLI is interrupted; see
`CHANGELOG.md`.

Package page: [@zarzmra/mcp-wiring](https://www.npmjs.com/package/@zarzmra/mcp-wiring).

## Quick start

```sh
npx --yes @zarzmra/mcp-wiring check --no-connect
npx --yes @zarzmra/mcp-wiring check --config ./.mcp.json
npx --yes @zarzmra/mcp-wiring check --connect
npx --yes @zarzmra/mcp-wiring check --format json
npx --yes @zarzmra/mcp-wiring check --strict --timeout 5000
npx --yes @zarzmra/mcp-wiring explain MCP005
```

> **An MCP configuration can run programs on your machine.** Probing a stdio
> server starts the `command` written in the configuration file, with its
> arguments. When `mcp-wiring check` finds the configuration by itself (no
> `--config`), it starts or contacts nothing unless you pass `--connect`, and
> says so in its output. In a project you do not trust, use `--no-connect`
> and read the file before probing it.

## Usage

`check` options: `--config <path>`, `--format terminal|json`, `--strict`
(warnings become errors), `--timeout <ms>`, `--allow-local`, `--connect`,
`--no-connect`, `--verbose` (include the sanitized, redacted body of a remote
HTTP error in MCP009; by default only the HTTP status is shown).

When servers are probed:

| How the configuration was found | Default         | `--connect` | `--no-connect` |
| ------------------------------- | --------------- | ----------- | -------------- |
| `--config <path>`               | probed          | probed      | not started    |
| auto-discovered                 | **not started** | probed      | not started    |

The result always says whether connectivity was verified: the terminal
summary prints `Connectivity verified for all N enabled server(s)` or
`Connectivity NOT verified for X of N`, and the JSON carries `connection`
(`authorized`, `not-authorized`, `disabled`), `summary.connectivity` and
`notes`.

Exit codes: `0` no errors, `1` diagnostic errors found, `2` invalid CLI usage,
`130`/`143`/`129`/`131` interrupted by SIGINT/SIGTERM/SIGHUP/SIGQUIT (the server being probed is
stopped first).
A server that was not probed (not authorized, `--no-connect`, a blocked
private destination with MCP011, or SSE with MCP012) does not fail the run on
its own: those are warnings, and connectivity is reported as not verified.
Use `--strict` to make any warning fail with exit `1`.

## Examples

`examples/valid-config.json` probes `examples/local-mcp-server.mjs`, a local
server with no network or package downloads; run it from a checkout of this
repository (`pnpm install --frozen-lockfile && pnpm build`):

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
  Connectivity verified for all 1 enabled server(s)
```

## Configuration

Supported shapes are documented in `docs/CONFIGURATION-SUPPORT.md`; diagnostic
codes in `docs/DIAGNOSTICS.md`.

## Security

Servers are started with argument arrays, never through a shell, and an
auto-discovered configuration is never started without `--connect`.
Environment values and headers are never printed; stderr, error messages, and
both output formats are redacted. Terminal control sequences (ANSI/CSI, OSC
title changes, BEL, C0/C1 controls) in anything a server or configuration
sends are removed before output, so a server cannot clear the screen, retitle
the terminal or fake `[PASS]` lines. Remote HTTP error bodies are not shown
unless `--verbose`. The DNS destination check has a documented
TOCTOU limit. See `docs/SECURITY.md`.

## Supported environments

Node.js 24+. The release CI gate verifies Ubuntu and Windows. Each job runs the
frozen-lockfile install, full check, and coverage suite, then packs the package
with `npm pack`, installs the tarball into a clean project outside the
repository (with the repository's `dist/` moved away), and runs the installed
CLI through `npx` and its bin shim (`--version`, `--help`, invalid command and
option exit codes). macOS is not included in the current release gate and has
not been validated for this release; compatibility should not be inferred.
`--allow-local` disables the private-destination protection entirely — only use
it for destinations you control. mcp-wiring is not a sandbox against a
malicious configuration (see the DNS TOCTOU limit in `docs/SECURITY.md`).
## Limitations

- JSON only; JSONC comments/trailing commas are reported as invalid JSON.
- SSE-only remote servers are not probed (Streamable HTTP only); they are
  validated statically and reported with MCP012 as a warning.
- It diagnoses; it does not edit configuration or invoke tools. For interactive
  inspection use MCP Inspector.

## Development

To run from a source checkout:

```sh
pnpm install --frozen-lockfile
pnpm build
node dist/cli.js --help
```

Checks:

```sh
pnpm install --frozen-lockfile
pnpm check
pnpm coverage
```

## Testing

Vitest suite with a controlled local fake MCP server (ok / hang / fail-init /
fail-tools / no-tools / leak / spawn-hang modes), an installed-bin wrapper
test, and audit regression tests. No external servers are contacted; DNS checks use an
injected resolver.

## Contributing

See `CONTRIBUTING.md`.

## License

MIT, Copyright (c) 2026 zarzmra.

## Other zarzmra developer tools

- [permission-surface](https://github.com/zarzmra/permission-surface) — audit local AI-agent permissions, configuration risks and exposed secrets.
- [touched-tests](https://github.com/zarzmra/touched-tests) — run the tests affected by your Git changes.

## Support

If mcp-wiring helps you, consider supporting its development through my [Amazon wishlist](https://www.amazon.com.mx/hz/wishlist/ls/2IR9SKRCKU7UO).
