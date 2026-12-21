# Configuration support

Verified against vendor documentation on 2026-12-21 (see RESEARCH.md).

| Format label | Shape                                                                                                                                                        | Clients                                      | Discovery path                              |
| ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------- | ------------------------------------------- |
| `mcpServers` | `{ "mcpServers": { name: { command, args, env } \| { url, headers } } }`                                                                                     | Claude Code, Claude Desktop, Cursor, generic | `.mcp.json`, `.cursor/mcp.json`, `mcp.json` |
| `servers`    | `{ "servers": { name: { type: "stdio", command, args, env } \| { type: "http", url, headers } } }`                                                           | VS Code (`.vscode/mcp.json`)                 | `.vscode/mcp.json`                          |
| `opencode`   | `{ "mcp": { "servers": { name: { type: "local", command: [exe, ...args], environment } \| { type: "remote", url } } } }`, plus v1 names directly under `mcp` | OpenCode                                     | `opencode.json`                             |

Environment references recognized in command/args/env/url/headers:
`${VAR}`, `${VAR:-default}`, `${env:VAR}`, `{env:VAR}`.
Editor host variables (`${workspaceFolder}`, `${workspaceFolderBasename}`,
`${userHome}`, `${pathSeparator}`, `${cwd}`, `${file}`, and the other VS Code
predefined variables) are treated as supplied by the host and never reported
as missing (MCP006); the ones resolvable locally are expanded, the rest are
left literal for the host. `${env:workspaceFolder}` is an explicit
environment lookup and is checked like any other variable.
`disabled: true` and `enabled: false` servers are reported as skipped and
are not validated or probed, so errors inside a disabled entry do not fail
the check.
Transport `type` values: `stdio`, `http`, `streamable-http` are probed;
`type: "sse"` servers are validated statically and reported with MCP012
(warning) because SSE is not probed. Unknown transport types are MCP003.
Unknown shapes produce MCP012 instead of being guessed.
