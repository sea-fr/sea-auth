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

### 3.3 Release Trigger Flow (Staging by Default)

By default, `scripts/publish-packages.mjs` and `.github/workflows/publish-packages.yml` publish to the **`staging`** dist-tag (`--tag staging`) so staging releases can be installed via `npm install sea-auth@staging` without overwriting `@latest`:

1. **Publish to npm Staging via GitHub Actions (`workflow_dispatch` or Tag)**:
   - Pushing a tag or triggering **Publish Packages to npm Staging** in GitHub Actions runs `node scripts/publish-packages.mjs --target npm --tag staging --wave auto --max-packages 25 --confirm --provenance`.
   - You can also set **`staging_suffix`** (e.g., `1` → publishes `0.1.0-staging.1` under `@staging`) or switch **`dist_tag`** to `latest` when ready for production promotion.
2. **Manual Staging & Wave Commands**:
   ```bash
   # Dry-run all 45 packages on the staging channel
   npm run release:publish:dry-run

   # Publish to npm Staging (Auto-wave: up to 25 unpublished packages per 24h)
   npm run release:publish:staging

   # Publish Wave 1 (23 packages, Day 1) to npm @staging
   npm run release:publish:staging:wave-1

   # Publish Wave 2 (22 packages, Day 2 / +24h) to npm @staging
   npm run release:publish:staging:wave-2

   # Publish with an explicit staging prerelease version suffix (e.g. 0.1.0-staging.1)
   node scripts/publish-packages.mjs --target npm --tag staging --staging-suffix 1 --wave auto --max-packages 25 --confirm

   # Publish to a custom private staging registry (e.g. Verdaccio / Nexus)
   NPM_STAGING_REGISTRY=https://staging-npm.internal.example.com npm run release:publish:staging

   # Promote / publish to production @latest when staging verification is complete
   npm run release:publish:npm:latest
   ```

---

## 4. Troubleshooting `npm error code EOTP` (One-Time Password Required in CI)

If GitHub Actions fails with:
```text
npm error code EOTP
npm error This operation requires a one-time password.
npm error Open this URL in your browser to authenticate: https://www.npmjs.com/auth/cli/***
```

### Root Cause
Your `NPM_TOKEN` secret in GitHub is either a **Classic "Publish" token** or a **Granular Access Token created without "Bypass two-factor authentication (2FA)"** enabled. In non-interactive CI runners (GitHub Actions), npm cannot open a browser or prompt for a 2FA code.

### Permanent Fix (Recommended for GitHub Actions CI/CD)
1. Sign in to **[npmjs.com](https://www.npmjs.com/)** → click your profile avatar → **Access Tokens** → **Generate New Token**.
2. Choose **one** of the following CI-compatible token types:
   - **Option A — Classic Token**: Select **"Automation"** (specifically designed for CI/CD to bypass 2FA prompts while keeping 2FA enforced on interactive logins).
   - **Option B — Granular Access Token**:
     - Under **Packages and scopes**, grant **Read and write** permission to `All packages` (or `sea-auth` and `@sea-auth/*`).
     - **CRITICAL**: Check the box **"Bypass two-factor authentication (2FA)"**.
3. Copy the newly generated `npm_...` token and update **`NPM_TOKEN`** in `https://github.com/sea-fr/sea-auth/settings/secrets/actions`.
4. (Optional check for `@sea-auth/*` scope): Go to your `@sea-auth` organization settings on npmjs.com (or existing package **Settings → Publishing access**) and verify it is set to **"Require two-factor authentication or an automation/granular access token"** (NOT *"Require two-factor authentication and disallow tokens"*).

### Manual Fallback with `--otp` / `NPM_OTP`
For local CLI publishing or one-off manual runs without a 2FA-bypass token, `scripts/publish-packages.mjs` and `.github/workflows/publish-packages.yml` also accept a 6-digit TOTP code:
```bash
node scripts/publish-packages.mjs --target npm --wave wave-1 --max-packages 25 --otp 123456 --confirm
```
*(Note: Because TOTP codes expire every 30 seconds, using an **Automation Token** or **Granular Token with Bypass 2FA** is strongly recommended when publishing a 23-package wave in GitHub Actions.)*

