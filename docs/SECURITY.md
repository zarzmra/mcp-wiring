# Security model

- No `shell: true`; stdio servers spawn with separated arguments.
- Only `initialize` and `tools/list` are sent. Tools are never executed.
- Per-server timeout (default 10s); the client/transport is always closed,
  terminating the child process.
- stderr is capped to a 4 KiB tail and redacted before display.
- Environment values and header values are never printed; only missing
  variable names are reported.
- HTTP probing only uses URLs from the configuration; private/local
  destinations are blocked unless `--allow-local` is passed. This is not a
  port scanner.
- A config symlink resolving outside the working directory raises MCP011
  (fatal with `--strict`).
- No telemetry, no network calls besides the configured MCP server itself.
