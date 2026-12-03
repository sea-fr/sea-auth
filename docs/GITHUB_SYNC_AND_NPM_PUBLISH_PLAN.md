# Sea Auth — Official GitHub Repository & Multi-Registry Publishing Plan

## 1. Official Open-Source Repository Overview

Sea Auth is an open-source TypeScript authentication framework published under the MIT License:

| Repository | Visibility | URL | Scope & Contents |
| :--- | :--- | :--- | :--- |
| **Official Monorepo** | **Public** | `https://github.com/sea-fr/sea-auth` | All 45 workspace packages (`packages/`), architecture and migration guides (`docs/`), AI discovery endpoints (`llm.txt`, `llm-full.txt`), comprehensive test suites (`tests/`), OSS governance (`LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md`), and automated CI + npm/GitHub Packages release workflows. |

---

## 2. Git Repository & Remote Setup

To push updates or initial commits to the official GitHub repository (`github.com/sea-fr/sea-auth`):

```bash
# 1. Verify all 45 packages and release checks
npm run build:packages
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

### 3.3 Release Trigger Flow (End-to-End)

1. **Tag a Release in the Public Repository**:
   ```bash
   git tag v0.1.0
   git push origin main --tags
   ```
2. **Automatic Wave-Gated npm + GitHub Packages Publication**:
   - Pushing tag `v0.1.0` (or publishing a GitHub Release) triggers `.github/workflows/publish-packages.yml`:
     - **Job 1 (`publish-npm`)**: Runs `node scripts/publish-packages.mjs --target npm --wave auto --max-packages 25 --confirm --provenance`. On Day 1, it publishes up to 25 packages (covering all 23 packages of Wave 1 plus the first 2 of Wave 2) and defers the remaining packages. A daily GitHub Actions cron schedule (`30 1 * * *`) or manual `workflow_dispatch` (`wave: wave-2` or `wave: auto`) automatically publishes the remaining Wave 2 packages after 24 hours, skipping all packages already on npm.
     - **Job 2 (`publish-github-packages`)**: Publishes all 45 packages to `https://npm.pkg.github.com/` under `@sea-fr` in a single run (GitHub Packages does not impose the 25/24h npm limit).
3. **Manual Wave Commands & Dry-Run Verification**:
   ```bash
   # Dry-run all 45 packages
   npm run release:publish:dry-run

   # Publish Wave 1 (23 packages, Day 1) to npm
   npm run release:publish:npm:wave-1

   # Publish Wave 2 (22 packages, Day 2 / +24h) to npm
   npm run release:publish:npm:wave-2

   # Publish all 45 packages to GitHub Packages
   npm run release:publish:github
   ```
