# Configuration support

Verified against vendor documentation on 2026-12-21 (see RESEARCH.md).

| Format label | Shape                                                                                                                                                        | Clients                                      | Discovery path                              |
| ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------- | ------------------------------------------- |
| `mcpServers` | `{ "mcpServers": { name: { command, args, env } \| { url, headers } } }`                                                                                     | Claude Code, Claude Desktop, Cursor, generic | `.mcp.json`, `.cursor/mcp.json`, `mcp.json` |
| `servers`    | `{ "servers": { name: { type: "stdio", command, args, env } \| { type: "http", url, headers } } }`                                                           | VS Code (`.vscode/mcp.json`)                 | `.vscode/mcp.json`                          |
| `opencode`   | `{ "mcp": { "servers": { name: { type: "local", command: [exe, ...args], environment } \| { type: "remote", url } } } }`, plus v1 names directly under `mcp` | OpenCode                                     | `opencode.json`                             |

Environment references recognized in command/args/env/url/headers:
`${VAR}`, `${VAR:-default}`, `${env:VAR}`, `{env:VAR}`.
`disabled: true` (OpenCode v2) and `enabled: false` (v1) servers are skipped.
Unknown shapes produce MCP012 instead of being guessed.
