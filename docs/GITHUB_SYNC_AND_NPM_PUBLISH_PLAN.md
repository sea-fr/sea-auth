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

### 3.2 4-Tier Topological Publish Order (`scripts/publish-packages.mjs`)

To guarantee zero broken dependency resolutions on npm or GitHub Packages, `scripts/publish-packages.mjs` publishes the 45 packages in 4 strict topological tiers:

| Tier | Architectural Layer | Packages Published |
| :--- | :--- | :--- |
| **Tier 1** | Core Engine (`1 package`) | `sea-auth` |
| **Tier 2** | Core Bridges, Standalone RBAC & Client SDK (`4 packages`) | `@sea-auth/adapters`, `@sea-auth/http`, `@sea-auth/rbac`, `@sea-auth/client` |
| **Tier 3** | Native & Edge DB Drivers, ORMs, Auth/Security/Enterprise Plugins & Reactive Bindings (`24 packages`) | `@sea-auth/sqlite`, `@sea-auth/postgres`, `@sea-auth/mysql`, `@sea-auth/mongodb`, `@sea-auth/redis`, `@sea-auth/d1`, `@sea-auth/libsql`, `@sea-auth/upstash`, `@sea-auth/drizzle`, `@sea-auth/prisma`, `@sea-auth/oauth`, `@sea-auth/magic-link`, `@sea-auth/otp`, `@sea-auth/two-factor`, `@sea-auth/passkey`, `@sea-auth/api-keys`, `@sea-auth/jwt`, `@sea-auth/audit`, `@sea-auth/saml`, `@sea-auth/scim`, `@sea-auth/admin`, `@sea-auth/react`, `@sea-auth/svelte`, `@sea-auth/vue` |
| **Tier 4** | OAuth Providers, 10 Framework Integrations, UI Kit & CLI (`16 packages`) | `@sea-auth/google`, `@sea-auth/github`, `@sea-auth/microsoft`, `@sea-auth/facebook`, `@sea-auth/seakit`, `@sea-auth/sveltekit`, `@sea-auth/nextjs`, `@sea-auth/nuxt`, `@sea-auth/hono`, `@sea-auth/elysia`, `@sea-auth/express`, `@sea-auth/fastify`, `@sea-auth/forge-fr`, `@sea-auth/zee`, `@sea-auth/ui`, `@sea-auth/cli` |

### 3.3 Release Trigger Flow (End-to-End)

1. **Tag a Release in the Repository**:
   ```bash
   git tag v0.1.0
   git push origin main --tags
   ```
2. **Automatic npm + GitHub Packages Publication**:
   - Pushing tag `v0.1.0` (or publishing a GitHub Release / triggering `workflow_dispatch`) triggers `.github/workflows/publish-packages.yml`:
     - **Job 1 (`publish-npm`)**: Publishes all 45 packages to `https://registry.npmjs.org/` with `--provenance --access public`.
     - **Job 2 (`publish-github-packages`)**: Publishes all 45 packages to `https://npm.pkg.github.com/` under `@sea-fr`.
3. **Local Dry-Run Verification**:
   ```bash
   npm run release:publish:dry-run
   ```
