# Architecture

`src/index.ts` contains the library: diagnostic registry, config parsers
(one normalizer per format), env-reference handling, executable resolution,
private-host classification, bounded probing via the official
`@modelcontextprotocol/client` SDK, and terminal formatting.
`src/cli.ts` is a thin Commander wrapper. Renaming the product only requires
changing `TOOL_NAME`, `package.json` name/bin, and documentation titles.
