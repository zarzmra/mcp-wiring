# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

## [0.1.1] - not published yet

### Security

- Secrets are now also redacted when they reach the server through `args`,
  `command` or `url` (`${VAR}` references, the value after a flag such as
  `--api-key`, credential-named query parameters), when a header credential is
  echoed without its `Bearer`-style scheme, when one secret is a prefix of
  another, and when a secret spans several lines.
- A secret cut in half by the 4 KiB stderr cap no longer leaks its second half.
- SIGINT, SIGTERM and SIGHUP stop the server being probed, with its whole
  process tree, before the CLI exits (130, 143, 129). It used to be orphaned.
- IPv6 destinations follow an explicit policy: only `2000::` to `2cff::`,
  the part of `2000::/3` that IANA has not reserved, minus its special-purpose
  blocks is public. Newly blocked: `fec0::/10`, `::/96`,
  `2001:2::/48` and the rest of `2001::/23` without a globally reachable entry,
  `3fff::/20`, `5f00::/16`, `100:0:0:1::/64` and all unassigned ranges.
- Secrets are also redacted when echoed URL-encoded, JSON-escaped or in base64,
  when a character is split between two stderr chunks, and when the password
  of a `Basic` header appears decoded.
- Processes that a server started are terminated whatever the result of the
  probe, also when the server crashed or answered with an error first (Linux
  and macOS). A second signal during the cleanup kills them at once.
- Secrets are redacted in a `command` that holds its arguments, in
  `--flag=value` and `NAME=value` arguments, in the default of a `${VAR:-...}`
  reference, when an environment value is printed trimmed or without its
  `Bearer` scheme, when only the password of a URL is printed, and when a
  timeout cuts the output in the middle of one.
- Line breaks in server names and error messages can no longer add fake
  `[PASS]` lines to the report.
- Server text can no longer block the CLI, and with it `--timeout` and Ctrl+C:
  redaction takes linear time and long texts are cut.
- A program that gets the pid of an ended server is never signalled.
- Credentials inside JSON values, connection strings, cookies, `--header=` and
  `--env=` options and shell commands are redacted when printed alone.
- SIGQUIT stops the server too (exit 131).

### Added

- `CheckOptions.signal` (`AbortSignal`) to interrupt a check from the API.

### Changed

- `bin` points to a dedicated entry file, `bin/mcp-wiring.js`, that calls the
  exported `main()` instead of relying on `dist/cli.js` detecting that it is
  the process entry point through npm's symlink or shim.

### Fixed

- CI: README formatting, and an ESLint `no-undef` error in
  `bin/mcp-wiring.js` that the formatting failure was hiding.
- Windows: a command written with its extension (`npx.cmd`, `node.exe`) is no
  longer reported as MCP005, a path without extension is resolved through
  `PATHEXT`, and `${userHome}` falls back to `USERPROFILE`.
- `--timeout` and Ctrl+C apply to the DNS lookup too.
- Windows: `Path` in any case, quoted `PATH` entries and spaces in `PATHEXT`.
- A directory is no longer accepted as an executable.
- README states the version that is actually published on npm.

### CI

- The packaged-install smoke test also runs the tarball through
  `npx --package` from a directory without a local install.

## [0.1.0] - 2026-12-21

First version published to npm.

### CI

- Each job now packs the package, installs the tarball into a clean project
  outside the repository and runs the installed CLI (`--version`, `--help`,
  invalid command/option exit codes, bin shim, ESM import) on Ubuntu, macOS
  and Windows.
- Actions pinned to full commit SHAs (`actions/checkout` v7.0.1,
  `pnpm/action-setup` v6.1.1, `actions/setup-node` v7.2.0), all on the
  Node.js 24 runtime; `persist-credentials: false`.
- Dependabot (npm and GitHub Actions, weekly, grouped minor/patch) and issue
  and pull request templates.

### Security

- Terminal control sequences (CSI/ANSI colors and screen clears, OSC title
  changes and hyperlinks, BEL, C0 and C1 controls, carriage return) in server
  stderr, error messages and configuration strings are removed before output
  (`sanitizeControl()`, applied by `redact()` and `redactSecrets()`).
- `check` no longer starts or contacts the servers of an auto-discovered
  configuration unless `--connect` is passed (`connect: true` in the API).
  An explicit `--config` is probed as before; `--no-connect` is unchanged.
- MCP009 no longer echoes the remote HTTP error body; `--verbose` restores it,
  sanitized and redacted.

### Added

- `--connect` and `--verbose` options.
- `CheckResult.connection`, `CheckResult.notes` and
  `CheckResult.summary.connectivity`; the terminal summary says whether
  connectivity was verified.

### Fixed

- Windows CI: tests no longer spawn `npm` (npm.cmd) or the bin symlink;
  `npm pack` runs through `npm-cli.js` with Node and the CLI through
  `dist/cli.js` with Node, both without a shell.

### Added

- Initial MVP implementation.

### Changed

- Adopted the approved product name `mcp-wiring` (package `@zarzmra/mcp-wiring`)
  before first publication; diagnostic/rule codes and behavior are unchanged.

### Fixed

- Independent audit close-out: DNS destination check now fails closed on
  empty or malformed DNS answers; CI matrix covers Linux/macOS/Windows with
  least-privilege permissions; coverage thresholds enforced (branches ≥ 80%).
- Adversarial audit fixes before first publication: the installed bin now
  runs through the npm/pnpm symlink instead of exiting 0 silently; Commander
  usage errors exit 2; `prepack` builds `dist/` and the scoped package
  publishes with public access; SSRF destination checks cover metadata,
  mapped, link-local and CGNAT addresses plus DNS answers; secrets are
  redacted from stderr, error messages, terminal and JSON output; JSON
  stdout stays clean for servers without the tools capability; hung servers
  are killed with their whole process tree inside a bounded cleanup;
  directory/FIFO config paths and parent-directory symlink escapes are
  diagnosed cleanly; SSE servers are reported, not probed; editor host
  variables are not false MCP006; disabled servers with broken entries no
  longer fail the check; HTTP failures include the status code; the example
  config now probes a local server without network access.
