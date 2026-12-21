# Releasing

The package is published to npm as `@zarzmra/mcp-wiring`. GitHub Actions
publishes GitHub Releases using npm Trusted Publishing (OIDC); no long-lived
npm publish token is stored in GitHub.

## One-time setup

1. Ensure npm account-level two-factor authentication is enabled.
2. Publish the first version interactively from a trusted local checkout (see
   **First release** below). npm requires the package to exist before a trusted
   publisher can be configured.
3. On npmjs.com, open the package
   **@zarzmra/mcp-wiring → Settings → Trusted publishing**.
4. Add a GitHub Actions trusted publisher with these exact values:
   - Organization or user: `zarzmra`
   - Repository: `mcp-wiring`
   - Workflow filename: `publish.yml`
   - Environment name: leave empty
   - Allow direct publishing with `npm publish`
5. Save the configuration. Complete the first successful trusted publish within
   two days, or npm expires the unvalidated configuration.

The workflow grants `id-token: write`, installs npm CLI 11.5.1 or newer,
validates the project, then publishes with OIDC. Do not create an `NPM_TOKEN`
GitHub secret.

## First release (one-time interactive publish)

From a trusted local checkout, on a machine where you can complete npm 2FA:

```sh
pnpm install --frozen-lockfile
pnpm check
npm install --global npm@^11.5.1
npm login
npm publish --access public
```

Complete the interactive npm 2FA challenge when prompted. The initial version
is `0.1.0`. Do not repeat this command if that version already exists on npm.

## Subsequent releases

1. Update the version in `package.json` and the lockfile as appropriate.
2. Ensure the default branch CI is green.
3. Create a GitHub Release with a tag matching the package version, prefixed
   with `v` (for example, `v0.1.1`), targeting `main`.
4. GitHub Actions runs `.github/workflows/publish.yml`, validates the package,
   and publishes through npm Trusted Publishing.
5. Confirm the workflow succeeds and verify:
   https://www.npmjs.com/package/@zarzmra/mcp-wiring

npm package versions are immutable; never create a second release for a
version already published.

## User command

After publication:

```sh
npx --yes @zarzmra/mcp-wiring check --no-connect
```

No global installation is required.
