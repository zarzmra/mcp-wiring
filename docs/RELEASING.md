# Releasing

The package is published to npm as `@zarzmra/mcp-wiring`. The GitHub Actions
workflow `.github/workflows/publish.yml` publishes when a GitHub Release is
created.

## One-time setup

1. Create a granular npm access token with permission to publish
   `@zarzmra/mcp-wiring`.
2. In the GitHub repository, open **Settings → Secrets and variables → Actions**.
3. Add a repository secret named `NPM_TOKEN` containing that token.

Do not commit the token or put it in a workflow file.

## First release

1. Confirm `package.json` has the intended version. The initial version is
   `0.1.0`.
2. Confirm the default branch is green in GitHub Actions.
3. Create a GitHub Release with tag `v0.1.0` and target `main`.
4. The publish workflow installs the frozen dependencies, runs `pnpm check`,
   then publishes the package publicly to npm.
5. Confirm the workflow succeeds and verify the package page:
   https://www.npmjs.com/package/@zarzmra/mcp-wiring

The release tag must match the version in `package.json` (without the leading
`v`). Do not create a second release for a version that npm already contains;
npm versions are immutable.

## User command

After the first successful publication:

```sh
npx --yes @zarzmra/mcp-wiring check --no-connect
```

No global installation is required.
