# Sea Auth — Official GitHub Repository & Multi-Registry Publishing Plan

## 1. Official Open-Source Repository Overview

Sea Auth is an open-source TypeScript authentication framework published under the MIT License:

| Repository | Visibility | URL | Scope & Contents |
| :--- | :--- | :--- | :--- |
| **Official Monorepo** | **Public** | `https://github.com/sea-fr/sea-auth` | All 45 workspace packages (`packages/`), architecture and migration guides (`docs/`), 33 synchronized portal docs (`docs/portal/*.md`), AI-agent native discovery endpoints (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `llms.txt`, `llms-full.txt`, 6 `llms-*.txt` topic bundles, `api-index.json`, `packages.json` under root & `docs/llms/`), comprehensive test suites (`tests/`), OSS governance (`LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md`), and automated CI + npm/GitHub Packages release workflows. |

---

## 2. Git Repository & Remote Setup

To push updates or initial commits to the official GitHub repository (`github.com/sea-fr/sea-auth`):

```bash
# 1. Verify all 45 packages, release checks, and AI-native docs parity
npm run build:packages
npm run generate:ai-docs
npm run release:check

# 2. Initialize git repository (if not already initialized) and set main branch
git init
git branch -M main

# 3. Connect official GitHub remote
git remote remove origin 2>/dev/null || true
git remote add origin https://github.com/sea-fr/sea-auth.git

# 4. Commit all project files and push to GitHub
git add -A
git commit -m "feat(release): Sea Auth v0.1.0 monorepo, docs & 45 packages"
git push -u origin main
```

---

## 3. Publishing All 45 Packages to npm & GitHub Packages

Package publication runs directly from the repository (`https://github.com/sea-fr/sea-auth`) via `.github/workflows/publish-packages.yml` and `scripts/publish-packages.mjs`.

### 3.1 Required Secrets in GitHub Repository (`sea-fr/sea-auth`)

In `https://github.com/sea-fr/sea-auth/settings/secrets/actions`:

1. **`NPM_TOKEN`**: An npm Automation Token from `https://www.npmjs.com` with publish access to `sea-auth` and the `@sea-auth/*` scope.
2. **`GITHUB_TOKEN`**: Provided automatically by GitHub Actions with `packages: write` and `id-token: write` permissions for publishing to **GitHub Packages** (`https://npm.pkg.github.com`) and generating **Sigstore npm provenance attestations**.

### 3.2 4-Tier Topological & 2-Wave Publish Order (`scripts/publish-packages.mjs`)

Because npm enforces a **25-package per 24-hour publication limit**, `scripts/publish-packages.mjs` splits the 45 topological packages into **2 dependency-safe waves** ($\le 25$ packages each) and inspects the live npm registry prior to publishing so already-published versions never consume the 24-hour quota:

| Wave (npm 24h Quota) | Tier | Architectural Layer | Packages Published |
| :--- | :--- | :--- | :--- |
| **Wave 1 (Day 1 · 23 Pkgs $\le 25$)** | **Tier 1** | Core Engine (`1 package`) | `sea-auth` |
| **Wave 1 (Day 1 · 23 Pkgs $\le 25$)** | **Tier 2** | Core Bridges, Standalone RBAC & Client SDK (`4 packages`) | `@sea-auth/adapters`, `@sea-auth/http`, `@sea-auth/rbac`, `@sea-auth/client` |
| **Wave 1 (Day 1 · 23 Pkgs $\le 25$)** | **Tier 3** | Native & Edge DB Drivers, ORMs & Core Auth/Security Plugins (`18 packages`) | `@sea-auth/sqlite`, `@sea-auth/postgres`, `@sea-auth/mysql`, `@sea-auth/mongodb`, `@sea-auth/redis`, `@sea-auth/d1`, `@sea-auth/libsql`, `@sea-auth/upstash`, `@sea-auth/drizzle`, `@sea-auth/prisma`, `@sea-auth/oauth`, `@sea-auth/magic-link`, `@sea-auth/otp`, `@sea-auth/two-factor`, `@sea-auth/passkey`, `@sea-auth/api-keys`, `@sea-auth/jwt`, `@sea-auth/audit` |
| **Wave 2 (Day 2 / +24h · 22 Pkgs $\le 25$)** | **Tier 4** | Enterprise SSO/SCIM/Admin, Reactive UI Hooks, OAuth Providers, 10 Framework Integrations, UI Kit & CLI (`22 packages`) | `@sea-auth/saml`, `@sea-auth/scim`, `@sea-auth/admin`, `@sea-auth/react`, `@sea-auth/svelte`, `@sea-auth/vue`, `@sea-auth/google`, `@sea-auth/github`, `@sea-auth/microsoft`, `@sea-auth/facebook`, `@sea-auth/seakit`, `@sea-auth/sveltekit`, `@sea-auth/nextjs`, `@sea-auth/nuxt`, `@sea-auth/hono`, `@sea-auth/elysia`, `@sea-auth/express`, `@sea-auth/fastify`, `@sea-auth/forge-fr`, `@sea-auth/zee`, `@sea-auth/ui`, `@sea-auth/cli` |

### 3.3 Release Trigger Flow (`npm stage publish` by Default)

By default, `scripts/publish-packages.mjs` and `.github/workflows/publish-packages.yml` use **`npm stage publish`** (`--stage --tag latest`, introduced in npm v12) to stage packages into npm's Staged Publishing queue without requiring an interactive 2FA prompt (`EOTP`) in CI, and supporting tokens restricted to staging (`E_STAGE_REQUIRED`):

1. **Stage Packages via GitHub Actions (`workflow_dispatch`, Tag, or Daily Cron)**:
   - Pushing a tag, running the scheduled daily cron (`30 1 * * *`), or triggering **Publish Packages to npm Staging** in GitHub Actions upgrades npm to `npm@latest` (`npm@12+`) and runs `node scripts/publish-packages.mjs --target npm --stage --tag latest --wave remaining --max-packages 25 --confirm`.
   - After a wave is staged, open **[npmjs.com](https://www.npmjs.com/)** (or run `npx npm@latest stage list` and `npx npm@latest stage approve <stage-id>`) to approve the staged packages with your 2FA.
2. **Manual `npm stage publish` & Wave Commands**:
   ```bash
   # Inspect live npm registry publication status across all 45 packages
   npm run release:status

   # Dry-run only unpublished packages (up to 25 per 24h) or all 45 packages
   npm run release:publish:remaining:dry-run
   npm run release:publish:dry-run

   # Stage remaining unpublished packages to npm via `npm stage publish` (<= 25 per 24h)
   npm run release:publish:remaining
   npm run release:publish:staging

   # Stage Wave 1 (23 packages, Day 1) or Wave 2 (22 packages, Day 2 / +24h) explicitly
   npm run release:publish:staging:wave-1
   npm run release:publish:staging:wave-2

   # List & approve staged packages locally with 2FA
   npx npm@latest stage list
   npx npm@latest stage approve <stage-id>
   ```

---

## 4. Troubleshooting `EOTP` & `E_STAGE_REQUIRED` (`npm stage publish`)

If npm returns:
```text
Cannot publish "sea-auth": this token can only publish to a staging area, and "sea-auth" does not exist yet. Use `npm stage publish` to stage its first version. (E_STAGE_REQUIRED)
```
or `npm error code EOTP`:

### How It Works
- **`npm stage publish` (`--stage`, default)**: Stages the package tarball to npm's staging area using `npm@12+` without triggering a 2FA prompt during GitHub Actions execution. Even if `--no-stage` (`npm publish`) is used, `scripts/publish-packages.mjs` automatically detects `E_STAGE_REQUIRED` and switches to `npm stage publish`.
- **Approving Staged Packages**: Once GitHub Actions finishes staging the wave, sign in to **[npmjs.com](https://www.npmjs.com/)** (or use `npx npm@latest stage list` / `npx npm@latest stage approve <stage-id>`) to complete 2FA proof-of-presence and make the staged versions live.
- **`@sea-auth/*` Organization Scope**: Before staging the `@sea-auth/*` scoped packages, ensure the free public **`sea-auth`** organization exists under your npm account at **[npmjs.com/org/create](https://www.npmjs.com/org/create)** (or pass `npm_scope` / `--npm-scope <your-npm-username>` if staging under a personal scope).


