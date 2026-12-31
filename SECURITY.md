# Security Policy

## Reporting a vulnerability

Use GitHub private vulnerability reporting. Do not open public issues for security problems.

## In scope

- Command injection through MCP server configuration parsing
- Exposure of secrets present in MCP config files
- Path traversal while reading local MCP configs

## Out of scope

- Running against untrusted MCP servers (network and process isolation is the caller's responsibility)

## Supported versions

Latest release only.

Maintained by zarzmra.
