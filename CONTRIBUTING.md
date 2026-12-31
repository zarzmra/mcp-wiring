# Contributing to mcp-wiring

Thank you for improving MCP diagnostics.

## Before you start

1. Read [CLA.md](CLA.md). Every pull request must include this sentence:

   > I have read CLA.md and I agree to it.

2. Open an issue for larger changes.

## Development setup

```bash
git clone https://github.com/zarzmra/mcp-wiring.git
cd mcp-wiring
pnpm install
pnpm test
pnpm lint
```

Use Node.js 20+ and pnpm. One focused change per pull request.

## Architecture guidelines

- Keep protocol checks pure and testable.
- No secrets hardcoded. Configuration via flags, env or config files only.
- Separate transport concerns (stdio / SSE / HTTP) from diagnosis logic.
- New checks should be small modules with clear pass/fail contracts.

## Pull request checklist

- [ ] CLA sentence in the PR body
- [ ] Tests and lint pass
- [ ] No secrets introduced
- [ ] Docs updated when behavior changes
