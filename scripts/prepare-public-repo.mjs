#!/usr/bin/env node
/**
 * Public Open-Source Repository Staging Engine
 *
 * Filters and stages ONLY the open-source packages (`packages/**`), documentation (`docs/**`,
 * `llm.txt`, `llm-full.txt`), package test suites, build/benchmark/publish scripts, and
 * open-source governance files for synchronization from the private full-stack monorepo
 * (`github.com/budhijokos/sea-auth`) to the public OSS repository (`https://github.com/sea-fr/sea-auth`).
 *
 * Explicitly excludes the private website & interactive workbench application (`src/`, `index.html`,
 * `vite.config.ts`, `metadata.json`).
 *
 * Usage:
 *   node scripts/prepare-public-repo.mjs
 *   node scripts/prepare-public-repo.mjs --out /tmp/sea-auth-public
 */
import fs from 'node:fs';
import path from 'node:path';
import { findAllWorkspacePackages } from './verify-release.mjs';

const rootDir = process.cwd();

const ROOT_OSS_FILES = [
  'LICENSE',
  'SECURITY.md',
  'CONTRIBUTING.md',
  'CODE_OF_CONDUCT.md',
  'CHANGELOG.md',
  'SKILL.md',
  '.env.example',
];

const PUBLIC_SCRIPTS = [
  'build-package.mjs',
  'link-workspaces.mjs',
  'verify-release.mjs',
  'prepare-public-repo.mjs',
  'benchmark-phase8.mjs',
  'benchmark-adapters.mjs',
  'publish-packages.mjs',
  'sync-package-metadata.mjs',
];

const PUBLIC_TESTS = [
  'owasp-security-suite.test.ts',
  'api-freeze.test.ts',
  'orm-types.test.ts',
  'database-contract.test.ts',
  'live-db.contract.test.ts',
  'edge-compatibility.test.ts',
  'shared-dal-contract.ts',
];

function copyRecursiveFiltered(srcDir, destDir) {
  if (!fs.existsSync(srcDir)) return;
  fs.mkdirSync(destDir, { recursive: true });

  for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '.git' || entry.name === '.DS_Store') {
      continue;
    }
    const srcPath = path.join(srcDir, entry.name);
    const destPath = path.join(destDir, entry.name);
    if (entry.isDirectory()) {
      copyRecursiveFiltered(srcPath, destPath);
    } else {
      fs.copyFileSync(srcPath, destPath);
    }
  }
}

export function buildPublicRootPackageJson() {
  const privatePkg = JSON.parse(fs.readFileSync(path.join(rootDir, 'package.json'), 'utf8'));

  return {
    name: 'sea-auth-monorepo',
    private: true,
    version: '0.1.0',
    description:
      'Sea Auth — Lightweight, modular, TypeScript-first authentication, multi-tenant RBAC, enterprise B2B SSO/SCIM/Admin, and frontend UI kit monorepo (45 packages).',
    type: 'module',
    license: 'MIT',
    repository: {
      type: 'git',
      url: 'git+https://github.com/sea-fr/sea-auth.git',
    },
    homepage: 'https://github.com/sea-fr/sea-auth#readme',
    bugs: {
      url: 'https://github.com/sea-fr/sea-auth/issues',
    },
    engines: {
      node: '>=20.0.0',
    },
    workspaces: privatePkg.workspaces,
    scripts: {
      build: 'npm run build:packages',
      'link:workspaces': 'node scripts/link-workspaces.mjs',
      'build:packages': privatePkg.scripts['build:packages'],
      lint: (privatePkg.scripts.lint || '').replace(/^tsc --noEmit && /, ''),
      test: 'vitest run',
      'test:live-db': 'vitest run tests/live-db.contract.test.ts',
      bench: 'node scripts/benchmark-phase8.mjs',
      'bench:db': 'node scripts/benchmark-adapters.mjs',
      'release:check': 'node scripts/verify-release.mjs',
      'release:status': 'node scripts/publish-packages.mjs --target npm --status',
      'release:publish:dry-run': 'node scripts/publish-packages.mjs --target both --stage --tag latest --wave all --dry-run',
      'release:publish:remaining:dry-run': 'node scripts/publish-packages.mjs --target npm --stage --tag latest --wave remaining --max-packages 25 --dry-run',
      'release:publish:remaining': 'node scripts/publish-packages.mjs --target npm --stage --tag latest --wave remaining --max-packages 25 --confirm',
      'release:publish:staging': 'node scripts/publish-packages.mjs --target npm --stage --tag latest --wave remaining --max-packages 25 --confirm',
      'release:publish:staging:wave-1': 'node scripts/publish-packages.mjs --target npm --stage --tag latest --wave wave-1 --max-packages 25 --confirm',
      'release:publish:staging:wave-2': 'node scripts/publish-packages.mjs --target npm --stage --tag latest --wave wave-2 --max-packages 25 --confirm',
      'release:publish:npm': 'node scripts/publish-packages.mjs --target npm --stage --tag latest --wave remaining --max-packages 25 --confirm',
      'release:publish:npm:wave-1': 'node scripts/publish-packages.mjs --target npm --stage --tag latest --wave wave-1 --max-packages 25 --confirm',
      'release:publish:npm:wave-2': 'node scripts/publish-packages.mjs --target npm --stage --tag latest --wave wave-2 --max-packages 25 --confirm',
      'release:publish:npm:direct': 'node scripts/publish-packages.mjs --target npm --no-stage --tag latest --wave remaining --max-packages 25 --confirm',
      'release:publish:github': 'node scripts/publish-packages.mjs --target github --no-stage --tag latest --wave all --confirm',
      'release:publish:all': 'node scripts/publish-packages.mjs --target both --stage --tag latest --wave remaining --max-packages 25 --confirm',
    },
    dependencies: {
      '@noble/hashes': privatePkg.dependencies['@noble/hashes'],
    },
    devDependencies: {
      '@types/express': privatePkg.devDependencies['@types/express'] || '^4.17.21',
      '@types/node': privatePkg.devDependencies['@types/node'],
      '@types/react': privatePkg.devDependencies['@types/react'] || '^19.3.0',
      '@types/react-dom': privatePkg.devDependencies['@types/react-dom'] || '^19.3.0',
      'drizzle-orm': privatePkg.devDependencies['drizzle-orm'],
      esbuild: privatePkg.devDependencies.esbuild,
      express: privatePkg.dependencies.express || '^4.21.2',
      react: privatePkg.dependencies.react || '^19.0.1',
      'react-dom': privatePkg.dependencies['react-dom'] || '^19.0.1',
      tsx: privatePkg.devDependencies.tsx,
      typescript: privatePkg.devDependencies.typescript,
      vite: privatePkg.dependencies.vite || '^8.3.0',
      vitest: privatePkg.devDependencies.vitest,
    },
  };
}

function buildPublicVitestConfig() {
  return `import path from 'node:path';
import { defineConfig } from 'vitest/config';

const rootDir = import.meta.dirname;

export default defineConfig({
  resolve: {
    alias: {
      'sea-auth': path.resolve(rootDir, 'packages/core/src/index.ts'),
      '@sea-auth/adapters': path.resolve(rootDir, 'packages/database/adapters/src/index.ts'),
      '@sea-auth/sqlite': path.resolve(rootDir, 'packages/database/sqlite/src/index.ts'),
      '@sea-auth/postgres': path.resolve(rootDir, 'packages/database/postgres/src/index.ts'),
      '@sea-auth/mysql': path.resolve(rootDir, 'packages/database/mysql/src/index.ts'),
      '@sea-auth/mongodb': path.resolve(rootDir, 'packages/database/mongodb/src/index.ts'),
      '@sea-auth/redis': path.resolve(rootDir, 'packages/database/redis/src/index.ts'),
      '@sea-auth/d1': path.resolve(rootDir, 'packages/database/d1/src/index.ts'),
      '@sea-auth/libsql': path.resolve(rootDir, 'packages/database/libsql/src/index.ts'),
      '@sea-auth/upstash': path.resolve(rootDir, 'packages/database/upstash/src/index.ts'),
      '@sea-auth/drizzle': path.resolve(rootDir, 'packages/database/orm/drizzle/src/index.ts'),
      '@sea-auth/prisma': path.resolve(rootDir, 'packages/database/orm/prisma/src/index.ts'),
      '@sea-auth/cli': path.resolve(rootDir, 'packages/cli/src/index.ts'),
      '@sea-auth/http': path.resolve(rootDir, 'packages/integrations/http/src/index.ts'),
      '@sea-auth/seakit': path.resolve(rootDir, 'packages/integrations/seakit/src/index.ts'),
      '@sea-auth/express': path.resolve(rootDir, 'packages/integrations/express/src/index.ts'),
      '@sea-auth/hono': path.resolve(rootDir, 'packages/integrations/hono/src/index.ts'),
      '@sea-auth/fastify': path.resolve(rootDir, 'packages/integrations/fastify/src/index.ts'),
      '@sea-auth/elysia': path.resolve(rootDir, 'packages/integrations/elysia/src/index.ts'),
      '@sea-auth/nextjs': path.resolve(rootDir, 'packages/integrations/nextjs/src/index.ts'),
      '@sea-auth/nuxt': path.resolve(rootDir, 'packages/integrations/nuxt/src/index.ts'),
      '@sea-auth/sveltekit': path.resolve(rootDir, 'packages/integrations/sveltekit/src/index.ts'),
      '@sea-auth/forge-fr': path.resolve(rootDir, 'packages/integrations/forge-fr/src/index.ts'),
      '@sea-auth/zee': path.resolve(rootDir, 'packages/integrations/zee/src/index.ts'),
      '@sea-auth/oauth': path.resolve(rootDir, 'packages/plugins/oauth/src/index.ts'),
      '@sea-auth/google': path.resolve(rootDir, 'packages/plugins/google/src/index.ts'),
      '@sea-auth/github': path.resolve(rootDir, 'packages/plugins/github/src/index.ts'),
      '@sea-auth/microsoft': path.resolve(rootDir, 'packages/plugins/microsoft/src/index.ts'),
      '@sea-auth/facebook': path.resolve(rootDir, 'packages/plugins/facebook/src/index.ts'),
      '@sea-auth/magic-link': path.resolve(rootDir, 'packages/plugins/magic-link/src/index.ts'),
      '@sea-auth/otp': path.resolve(rootDir, 'packages/plugins/otp/src/index.ts'),
      '@sea-auth/two-factor': path.resolve(rootDir, 'packages/plugins/two-factor/src/index.ts'),
      '@sea-auth/passkey': path.resolve(rootDir, 'packages/plugins/passkey/src/index.ts'),
      '@sea-auth/api-keys': path.resolve(rootDir, 'packages/plugins/api-keys/src/index.ts'),
      '@sea-auth/jwt': path.resolve(rootDir, 'packages/plugins/jwt/src/index.ts'),
      '@sea-auth/audit': path.resolve(rootDir, 'packages/plugins/audit/src/index.ts'),
      '@sea-auth/saml': path.resolve(rootDir, 'packages/plugins/saml/src/index.ts'),
      '@sea-auth/scim': path.resolve(rootDir, 'packages/plugins/scim/src/index.ts'),
      '@sea-auth/admin': path.resolve(rootDir, 'packages/plugins/admin/src/index.ts'),
      '@sea-auth/rbac': path.resolve(rootDir, 'packages/rbac/src/index.ts'),
      '@sea-auth/client': path.resolve(rootDir, 'packages/client/src/index.ts'),
      '@sea-auth/react': path.resolve(rootDir, 'packages/react/src/index.ts'),
      '@sea-auth/svelte': path.resolve(rootDir, 'packages/svelte/src/index.ts'),
      '@sea-auth/vue': path.resolve(rootDir, 'packages/vue/src/index.ts'),
      '@sea-auth/ui': path.resolve(rootDir, 'packages/ui/src/index.ts'),
    },
  },
  test: {
    include: ['packages/**/tests/**/*.test.ts', 'tests/**/*.test.ts'],
  },
});
`;
}

function buildPublicCiWorkflow() {
  return `name: Sea Auth Public Monorepo CI

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

jobs:
  verify:
    name: Build, Typecheck, OWASP Suite & Release Audit (Node \${{ matrix.node-version }})
    runs-on: ubuntu-latest
    strategy:
      fail-fast: false
      matrix:
        node-version: ['22.x', '24.x']

    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Setup Node.js \${{ matrix.node-version }}
        uses: actions/setup-node@v4
        with:
          node-version: \${{ matrix.node-version }}

      - name: Upgrade npm to latest
        run: npm install -g npm@latest

      - name: Install dependencies
        run: npm install --legacy-peer-deps

      - name: Build all 45 workspace packages
        run: npm run build:packages

      - name: Run strict TypeScript typechecking across all 45 packages
        run: npm run lint

      - name: Run unit, integration, and OWASP adversarial test suites
        run: npm run test

      - name: Verify 45-package release readiness
        run: npm run release:check

      - name: Run separated performance benchmarks
        run: npm run bench && npm run bench:db
`;
}

function buildPublicPublishWorkflow() {
  return `name: Publish Packages to npm Staging (25/24h Wave-Gated) & GitHub Packages

on:
  release:
    types: [published]
  push:
    tags:
      - 'v*'
  schedule:
    # Automatically runs every 24 hours at 01:30 UTC to publish any remaining Wave 2
    # packages that were deferred by npm's 25-packages-per-24-hours rate limit.
    - cron: '30 1 * * *'
  workflow_dispatch:
    inputs:
      target:
        description: 'Target registry (both, npm, or github)'
        required: true
        default: 'npm'
        type: choice
        options:
          - npm
          - both
          - github
      dist_tag:
        description: 'npm dist-tag attached to the staged package (latest by default when approved on npmjs.com)'
        required: true
        default: 'latest'
        type: choice
        options:
          - latest
          - staging
          - next
          - beta
      stage_mode:
        description: 'Use \`npm stage publish\` (true = stage to npm staging area for 2FA approval; false = direct \`npm publish\`)'
        required: true
        default: true
        type: boolean
      staging_suffix:
        description: 'Optional prerelease version suffix (e.g. "1" -> 0.1.0-staging.1; leave empty for 0.1.0)'
        required: false
        default: ''
        type: string
      npm_scope:
        description: 'Optional npm scope override (e.g. your npm username if @sea-auth org is not created yet; leave empty for sea-auth / @sea-auth/*)'
        required: false
        default: ''
        type: string
      wave:
        description: 'npm 25/24h publish wave (remaining=only unpublished pkgs up to 25, auto=all checked, wave-1=23 pkgs, wave-2=22 pkgs, all=45 pkgs)'
        required: true
        default: 'remaining'
        type: choice
        options:
          - remaining
          - auto
          - wave-1
          - wave-2
          - all
      max_packages:
        description: 'Maximum packages to stage/publish to npm in this 24-hour window (npm limit is 25)'
        required: true
        default: '25'
        type: string
      dry_run:
        description: 'Run in dry-run verification mode without staging/publishing'
        required: true
        default: false
        type: boolean
      otp:
        description: 'Optional 6-digit npm 2FA OTP code'
        required: false
        default: ''
        type: string

permissions:
  contents: read
  packages: write
  id-token: write

jobs:
  publish-npm:
    name: Stage / Publish to npm Registry (\`npm stage publish\`, 25-Package/24h Quota Safe)
    if: \${{ github.event_name != 'workflow_dispatch' || inputs.target == 'npm' || inputs.target == 'both' }}
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Setup Node.js for npm Registry
        uses: actions/setup-node@v4
        with:
          node-version: '22.x'
          registry-url: 'https://registry.npmjs.org'

      - name: Upgrade npm to latest (npm v12+ required for \`npm stage publish\`) & sanitize .npmrc
        run: |
          if [ -n "\${NPM_CONFIG_USERCONFIG:-}" ] && [ -f "$NPM_CONFIG_USERCONFIG" ]; then
            sed -i '/always-auth/d' "$NPM_CONFIG_USERCONFIG" || true
          fi
          if [ -f "$HOME/.npmrc" ]; then
            sed -i '/always-auth/d' "$HOME/.npmrc" || true
          fi
          npm install -g npm@latest

      - name: Install dependencies & build all 45 packages
        run: npm install --legacy-peer-deps && npm run build:packages && npm run release:check

      - name: Stage wave to npm via \`npm stage publish\` (respecting 25 packages / 24h rate limit)
        env:
          NODE_AUTH_TOKEN: \${{ secrets.NPM_TOKEN }}
          NPM_OTP: \${{ inputs.otp || '' }}
          NPM_PUBLISH_TAG: \${{ inputs.dist_tag || 'latest' }}
          NPM_STAGE_PUBLISH: \${{ inputs.stage_mode != false && 'true' || 'false' }}
          NPM_STAGING_SUFFIX: \${{ inputs.staging_suffix || '' }}
          NPM_SCOPE: \${{ inputs.npm_scope || '' }}
          WAVE_MODE: \${{ inputs.wave || 'remaining' }}
          MAX_PKGS: \${{ inputs.max_packages || '25' }}
          DRY_RUN: \${{ inputs.dry_run || 'false' }}
        run: |
          STAGE_FLAG="--stage"
          if [ "$NPM_STAGE_PUBLISH" = "false" ]; then
            STAGE_FLAG="--no-stage"
          fi
          if [ -z "$NODE_AUTH_TOKEN" ] && [ "$DRY_RUN" != "true" ]; then
            echo "Skipping live npm stage publish because NPM_TOKEN secret is not configured (running dry-run instead)."
            node scripts/publish-packages.mjs --target npm $STAGE_FLAG --tag "$NPM_PUBLISH_TAG" --wave "$WAVE_MODE" --max-packages "$MAX_PKGS" --dry-run
          elif [ "$DRY_RUN" = "true" ]; then
            node scripts/publish-packages.mjs --target npm $STAGE_FLAG --tag "$NPM_PUBLISH_TAG" --wave "$WAVE_MODE" --max-packages "$MAX_PKGS" --dry-run
          else
            node scripts/publish-packages.mjs --target npm $STAGE_FLAG --tag "$NPM_PUBLISH_TAG" --wave "$WAVE_MODE" --max-packages "$MAX_PKGS" --confirm
          fi

  publish-github-packages:
    name: Publish 45 Packages to GitHub Packages (npm.pkg.github.com)
    if: \${{ (github.event_name == 'release' || github.event_name == 'push') || (github.event_name == 'workflow_dispatch' && (inputs.target == 'github' || inputs.target == 'both')) }}
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Setup Node.js for GitHub Packages
        uses: actions/setup-node@v4
        with:
          node-version: '22.x'
          registry-url: 'https://npm.pkg.github.com'
          scope: '@sea-fr'

      - name: Sanitize .npmrc (remove deprecated always-auth config injected by setup-node)
        run: |
          if [ -n "\${NPM_CONFIG_USERCONFIG:-}" ] && [ -f "$NPM_CONFIG_USERCONFIG" ]; then
            sed -i '/always-auth/d' "$NPM_CONFIG_USERCONFIG" || true
          fi
          if [ -f "$HOME/.npmrc" ]; then
            sed -i '/always-auth/d' "$HOME/.npmrc" || true
          fi

      - name: Install dependencies & build all 45 packages
        run: npm install --legacy-peer-deps && npm run build:packages && npm run release:check

      - name: Publish packages in topological order to GitHub Packages
        env:
          NODE_AUTH_TOKEN: \${{ secrets.GITHUB_TOKEN }}
          GITHUB_PACKAGES_SCOPE: 'sea-fr'
          NPM_PUBLISH_TAG: \${{ inputs.dist_tag || 'latest' }}
          NPM_STAGING_SUFFIX: \${{ inputs.staging_suffix || '' }}
          DRY_RUN: \${{ inputs.dry_run || 'false' }}
        run: |
          if [ "$DRY_RUN" = "true" ]; then
            node scripts/publish-packages.mjs --target github --no-stage --tag "$NPM_PUBLISH_TAG" --wave all --dry-run
          else
            node scripts/publish-packages.mjs --target github --no-stage --tag "$NPM_PUBLISH_TAG" --wave all --confirm --no-provenance
          fi
`;
}

function buildPublicReadme() {
  return `# Sea Auth

<p align="center">
  <strong>Authentication Made Simple, Security Made Powerful.</strong><br />
  A modular, lightweight, type-safe, framework-agnostic TypeScript authentication, multi-tenant RBAC, enterprise B2B SSO/SCIM, and frontend UI kit framework across <strong>45 workspace packages</strong> with secure-by-default primitives, Edge &amp; serverless database drivers, ORM bridges, 10 server framework integrations, API keys/JWT/Audit/SAML/SCIM/Admin plugins, and reactive UI bindings.
</p>

<p align="center">
  <a href="https://sea-auth.pages.dev"><strong>🌐 Official Website, Documentation &amp; Interactive Workbench: https://sea-auth.pages.dev</strong></a>
</p>

<p align="center">
  <a href="https://sea-auth.pages.dev"><img src="https://img.shields.io/badge/website-sea--auth.pages.dev-0B666A.svg?logo=cloudflare" alt="Website: sea-auth.pages.dev" /></a>
  <a href="https://github.com/sea-fr/sea-auth/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT" /></a>
  <a href="https://www.typescriptlang.org/"><img src="https://img.shields.io/badge/TypeScript-Strict-blue.svg" alt="TypeScript Strict" /></a>
  <a href="https://nodejs.org/"><img src="https://img.shields.io/badge/node-%3E%3D20.0.0-brightgreen.svg" alt="Node >= 20.0.0" /></a>
  <a href="https://github.com/sea-fr/sea-auth"><img src="https://img.shields.io/badge/packages-45%20workspace%20pkgs-176B87.svg" alt="45 Workspace Packages" /></a>
  <a href="https://github.com/sea-fr/sea-auth/actions"><img src="https://img.shields.io/badge/security-Edge%20%26%20OWASP%20ASVS%20v4.0-darkgreen.svg" alt="Edge & OWASP ASVS Aligned" /></a>
</p>

---

## Highlights

- 🔒 **Secure by Default**: OWASP-aligned Argon2id password hashing (\`@noble/hashes\`), 256-bit cryptographically secure session tokens, SHA-256 hashed database storage, constant-time comparisons (\`constantTimeEqual\`), strict \`Origin\`/\`Referer\` CSRF protection, and automated secret redaction.
- 🌐 **100% Web Standard Edge Ready**: Core engine, HTTP router, OAuth/OIDC, SAML 2.0, SCIM 2.0, Admin, API Keys, JWT/JWKS, Audit Logs, Hono, Seakit, Cloudflare D1, Turso libSQL, and Upstash Redis REST run natively across **25 Edge-compatible packages** in **Cloudflare Workers**, **Vercel Edge**, **Deno**, **Bun**, and **Node.js >= 20**.
- 🎨 **Reactive Frontend Hooks & Accessible UI Kit**: First-class client bindings for **React 19** (\`@sea-auth/react\`), **Svelte 5** (\`@sea-auth/svelte\`), and **Vue 3** (\`@sea-auth/vue\`), plus WCAG AA Tailwind & headless components (\`@sea-auth/ui\`).
- 🧩 **Deterministic Plugin DAG**: Micro-kernel architecture with cycle-checked dependency resolution, semantic version constraints, isolated request hooks (\`onRequest\`, \`onBeforeAction\`, \`onAfterAction\`), and LIFO teardown.
- 🗄️ **Database & ORM Agnostic**: Official adapters for **SQLite**, **PostgreSQL**, **MySQL**, **MongoDB**, **Redis**, **Cloudflare D1**, **Turso / libSQL**, and **Upstash Redis REST**, alongside native schema generators and adapters for **Drizzle ORM** and **Prisma**.
- ⚡ **10 First-Class Framework Integrations**: Native adapters and route guards for **Seakit** (\`@sea/kit\`), **Next.js** (App Router, Server Actions & DAL), **Nuxt** (Nitro/h3), **SvelteKit**, **Hono**, **Elysia**, **Express**, **Fastify**, **Forge**, and **Zee**.
- 🛡️ **Role-Based & Attribute Access Control (RBAC/ABAC)**: Standalone authorization engine (\`@sea-auth/rbac\`) supporting hierarchical roles, wildcard permissions, dynamic context-aware ABAC policies, and multi-tenant organizations, teams, and invitations.
- 🔑 **Enterprise SSO, Provisioning, MFA & M2M Security**: **SAML 2.0** (\`@sea-auth/saml\`) with Exclusive C14N & XSW defenses, **SCIM 2.0** (\`@sea-auth/scim\`) synced with RBAC Teams, **Audited Admin & Impersonation** (\`@sea-auth/admin\`), OAuth 2.0 / OIDC, Magic Links, OTP, TOTP, WebAuthn Passkeys, Scoped API Keys, Stateless EdDSA/ES256 JWT + JWKS, and Hash-Chained Security Audit Logs.
- 🤖 **AI-Agent Native Documentation**: Token-efficient \`/llms.txt\`, \`SKILL.md\`, \`AGENTS.md\`, \`.cursorrules\`, \`CLAUDE.md\`, 6 topic bundles (\`/llms-*.txt\`), \`/api-index.json\` (794 verified \`.d.ts\` symbols across 45 packages), \`/docs/<slug>.md\`, \`/packages/<pkg>.md\`, and \`Accept: text/markdown\` edge content negotiation both in-repo (\`SKILL.md\`, \`docs/llms/*\`, \`docs/portal/*.md\`) and live at [sea-auth.pages.dev/ai](https://sea-auth.pages.dev/ai).
- 🚀 **Zero Dependency Bloat**: Core engine relies strictly on audited, pure-TypeScript cryptography (\`@noble/hashes\`) and Web Standard APIs (\`Request\`, \`Response\`, \`Headers\`, \`crypto\`).

---

## 45 Monorepo Packages (4 Topological Tiers)

Sea Auth is structured as a unified monorepo published across 4 dependency tiers:

| Tier | Architectural Layer | Packages | Description |
| :--- | :--- | :--- | :--- |
| **Tier 1** | **Core Engine** | \`sea-auth\` | Core authentication engine, session & token rotation manager, Argon2id hasher, crypto primitives, CSRF/origin guard, and plugin DAG manager. |
| **Tier 2** | **Bridges, RBAC & Client** | \`@sea-auth/adapters\`<br />\`@sea-auth/http\`<br />\`@sea-auth/rbac\`<br />\`@sea-auth/client\` | Unified Data Access Layer (DAL) interfaces, Web Standard HTTP router, standalone RBAC/ABAC multi-tenant authorization engine, and universal browser/SSR client SDK. |
| **Tier 3** | **Databases, ORMs, Plugins & Bindings** | \`@sea-auth/sqlite\`<br />\`@sea-auth/postgres\`<br />\`@sea-auth/mysql\`<br />\`@sea-auth/mongodb\`<br />\`@sea-auth/redis\`<br />\`@sea-auth/d1\`<br />\`@sea-auth/libsql\`<br />\`@sea-auth/upstash\`<br />\`@sea-auth/drizzle\`<br />\`@sea-auth/prisma\`<br />\`@sea-auth/oauth\`<br />\`@sea-auth/magic-link\`<br />\`@sea-auth/otp\`<br />\`@sea-auth/two-factor\`<br />\`@sea-auth/passkey\`<br />\`@sea-auth/api-keys\`<br />\`@sea-auth/jwt\`<br />\`@sea-auth/audit\`<br />\`@sea-auth/saml\`<br />\`@sea-auth/scim\`<br />\`@sea-auth/admin\`<br />\`@sea-auth/react\`<br />\`@sea-auth/svelte\`<br />\`@sea-auth/vue\` | Production database drivers (Node + Edge/Serverless), Drizzle/Prisma ORM adapters & schema generators, first-party auth/security/enterprise/audit plugins, and reactive frontend framework bindings. |
| **Tier 4** | **Providers, Frameworks, UI Kit & CLI** | \`@sea-auth/google\`<br />\`@sea-auth/github\`<br />\`@sea-auth/microsoft\`<br />\`@sea-auth/facebook\`<br />\`@sea-auth/seakit\`<br />\`@sea-auth/sveltekit\`<br />\`@sea-auth/nextjs\`<br />\`@sea-auth/nuxt\`<br />\`@sea-auth/hono\`<br />\`@sea-auth/elysia\`<br />\`@sea-auth/express\`<br />\`@sea-auth/fastify\`<br />\`@sea-auth/forge-fr\`<br />\`@sea-auth/zee\`<br />\`@sea-auth/ui\`<br />\`@sea-auth/cli\` | Official OAuth identity provider presets, 10 server framework integrations, WCAG AA UI component kit & headless controllers, and developer CLI. |

---

## Quick Start

### 1. Installation

\`\`\`bash
# Core engine + SQLite adapter + framework integration + client SDK
npm install sea-auth @sea-auth/sqlite @sea-auth/seakit @sea-auth/client

# Or use Drizzle ORM / RBAC
npm install sea-auth @sea-auth/drizzle @sea-auth/rbac
\`\`\`

### 2. Core Engine Initialization

\`\`\`ts
import { SeaAuth, defineConfig } from 'sea-auth';
import { createSqliteAdapter } from '@sea-auth/sqlite';
import { rbacPlugin } from '@sea-auth/rbac';

export const auth = SeaAuth(
  defineConfig({
    appName: 'My Application',
    basePath: '/api/auth',
    secret: process.env.SEA_AUTH_SECRET!,
    trustedOrigins: ['https://app.example.com', 'http://localhost:3000'],
    database: createSqliteAdapter({ dbPath: './sea-auth.db' }),
    session: {
      strategy: 'database',
      maxAge: 60 * 60 * 24 * 7, // 7 days
      updateAge: 60 * 60 * 24,   // 24 hours
      cookie: {
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'lax',
        httpOnly: true,
      },
    },
    plugins: [rbacPlugin()],
  })
);

await auth.init();
\`\`\`

### 3. Framework Integration Examples

**Seakit (\`@sea-auth/seakit\`)**:

\`\`\`ts
// src/hooks.server.ts
import type { Handle } from '@sea/kit';
import { sequence } from '@sea/kit';
import { createSeaAuthHandle } from '@sea-auth/seakit';
import { auth } from '$lib/server/auth';

export const handle: Handle = sequence(createSeaAuthHandle(auth), async ({ event, resolve }) => {
  if (event.url.pathname.startsWith('/dashboard') && !event.locals.session) {
    return new Response(null, { status: 302, headers: { Location: '/login' } });
  }
  return resolve(event);
});
\`\`\`

**Next.js App Router (\`@sea-auth/nextjs\`)**:

\`\`\`ts
// app/api/auth/[...sea]/route.ts
import { createNextRouteHandler } from '@sea-auth/nextjs';
import { auth } from '@/lib/auth';

export const { GET, POST } = createNextRouteHandler(auth);
\`\`\`

\`\`\`tsx
// app/dashboard/page.tsx
import { requireServerSession } from '@sea-auth/nextjs';
import { auth } from '@/lib/auth';

export default async function DashboardPage() {
  const { user } = await requireServerSession(auth, { redirectTo: '/login' });
  return <h1>Welcome back, {user.email}!</h1>;
}
\`\`\`

**Express (\`@sea-auth/express\`)**:

\`\`\`ts
import express from 'express';
import { createExpressAuthHandler, createExpressAuthMiddleware, requireExpressAuth } from '@sea-auth/express';
import { auth } from './auth';

const app = express();
app.use(express.json());
app.use(createExpressAuthMiddleware(auth));
app.all('/api/auth/*', createExpressAuthHandler(auth));
app.get('/api/profile', requireExpressAuth(), (req, res) => {
  res.json({ user: req.seaAuth?.user });
});
\`\`\`

---

## Security Architecture & OWASP Alignment

| Threat Category | OWASP ASVS | Sea Auth Defense Implementation |
| :--- | :--- | :--- |
| **Credential Storage** | V2.1 Password Security | Argon2id hashing with OWASP-recommended parameters (\`memoryCost: 19456\` KiB / 19 MiB, \`timeCost: 2\`, \`parallelism: 1\`, \`hashLength: 32\`) via audited \`@noble/hashes/argon2\`. |
| **Session Hijacking** | V3.2 Session Binding | 256-bit cryptographically secure random session tokens (CSPRNG). Only SHA-256 hashes enter persistence; raw tokens are never stored. |
| **CSRF & Origin Spoofing** | V4.2 Token Generation | Automated strict verification of \`Origin\` and \`Referer\` headers against \`trustedOrigins\` for all state-changing requests. |
| **Timing Attacks** | V2.8 Password Verification | Constant-time byte-by-byte comparisons (\`constantTimeEqual\` / \`crypto.timingSafeEqual\`) for all token, OTP, and signature verifications. |
| **Information Disclosure** | V13.1 Generic Exceptions | Typed error hierarchy (\`SeaAuthError\`, \`SeaAuthSecurityError\`, \`SeaAuthValidationError\`, \`SeaAuthRedirectError\`) with automatic redaction of secrets, hashes, and internal stack traces. |
| **Brute Force & Flooding** | V2.2 Rate Limiting | Built-in sliding-window rate limiter per IP and identifier on sensitive auth routes (\`/sign-in\`, \`/sign-up\`, \`/otp\`, \`/two-factor\`). |

---

## Developer CLI (\`@sea-auth/cli\`)

\`\`\`bash
# Initialize a new Sea Auth configuration file (src/lib/auth.ts + .env.example)
npx sea-auth init

# Generate production Drizzle or Prisma schemas
npx sea-auth generate --orm drizzle --provider postgres --out ./src/db/auth-schema.ts
npx sea-auth generate --orm prisma --provider mysql --out ./prisma/schema.prisma

# Audit configuration, secret entropy, and environment health
npx sea-auth doctor

# Run pending database migrations and display workspace diagnostics
npx sea-auth migrate
npx sea-auth info
\`\`\`

---

## Website, Documentation & AI Agent Endpoints

Explore interactive guides, live API playground, security audits, and adapter benchmarks on our official website and synchronized in-repo documentation:

- **Live Website & Interactive Workbench**: [https://sea-auth.pages.dev](https://sea-auth.pages.dev)
- **AI Agent Hub & 45-Package Contract Explorer**: [https://sea-auth.pages.dev/ai](https://sea-auth.pages.dev/ai)
- **Interactive Workbench Modules**: [https://sea-auth.pages.dev/workbench](https://sea-auth.pages.dev/workbench)
- **Agent Skills Specification (\`SKILL.md\`)**: [https://sea-auth.pages.dev/SKILL.md](https://sea-auth.pages.dev/SKILL.md) ([in-repo \`./SKILL.md\`](./SKILL.md))
- **AI Agent Master Index (\`llms.txt\`)**: [https://sea-auth.pages.dev/llms.txt](https://sea-auth.pages.dev/llms.txt) ([in-repo \`./docs/llms/llms.txt\`](./docs/llms/llms.txt))
- **Verified TypeScript Symbol Index (\`api-index.json\`)**: [https://sea-auth.pages.dev/api-index.json](https://sea-auth.pages.dev/api-index.json) ([in-repo \`./docs/llms/api-index.json\`](./docs/llms/api-index.json))
- **All 33 Documentation Pages in Markdown**: [https://sea-auth.pages.dev/docs/introduction.md](https://sea-auth.pages.dev/docs/introduction.md) ([in-repo \`./docs/portal/\`](./docs/portal))
- **Drop-In Agent Rules**: [\`AGENTS.md\`](https://sea-auth.pages.dev/AGENTS.md), [\`.cursorrules\`](https://sea-auth.pages.dev/.cursorrules), [\`CLAUDE.md\`](https://sea-auth.pages.dev/CLAUDE.md), [\`llms-full.txt\`](https://sea-auth.pages.dev/llms-full.txt) ([in-repo \`./docs/llms/\`](./docs/llms))
- **In-Repo Architecture & Roadmaps**: [\`docs/\`](./docs)

---

## Verification & Benchmarks

\`\`\`bash
# Build ESM, CJS, and TypeScript declarations for all 45 packages
npm run build:packages

# Strict TypeScript typechecking across all 45 packages
npm run lint

# Run unit, integration, Edge compatibility, API freeze, and OWASP adversarial test suites
npm run test

# Verify 45-package release readiness
npm run release:check

# Run engine & database adapter benchmarks
npm run bench
npm run bench:db
\`\`\`

---

## Contributing, Security & License

- **Official Website**: [https://sea-auth.pages.dev](https://sea-auth.pages.dev)
- **Source Repository**: [https://github.com/sea-fr/sea-auth](https://github.com/sea-fr/sea-auth)
- **Contributing Guide**: Please read [\`CONTRIBUTING.md\`](./CONTRIBUTING.md) and [\`CODE_OF_CONDUCT.md\`](./CODE_OF_CONDUCT.md) before submitting pull requests.
- **Security Policy**: Report security vulnerabilities responsibly as described in [\`SECURITY.md\`](./SECURITY.md).
- **Changelog**: Track release updates in [\`CHANGELOG.md\`](./CHANGELOG.md).
- **License**: Released under the [MIT License](./LICENSE).
`;
}

export function stagePublicRepository(outDir = path.join(rootDir, '.public-repo-stage')) {
  if (fs.existsSync(outDir)) {
    fs.rmSync(outDir, { recursive: true, force: true });
  }
  fs.mkdirSync(outDir, { recursive: true });

  // 1. Copy packages/** (excluding node_modules)
  copyRecursiveFiltered(path.join(rootDir, 'packages'), path.join(outDir, 'packages'));

  // 2. Copy docs/** (including docs/llms/* and docs/portal/*.md) and attach AI agent files to root
  copyRecursiveFiltered(path.join(rootDir, 'docs'), path.join(outDir, 'docs'));
  const llmsDir = path.join(outDir, 'docs', 'llms');
  fs.mkdirSync(llmsDir, { recursive: true });
  const aiStageFiles = [
    'llm.txt',
    'llm-full.txt',
    'llms.txt',
    'llms-full.txt',
    'llms-core.txt',
    'llms-db.txt',
    'llms-auth-plugins.txt',
    'llms-enterprise-rbac.txt',
    'llms-frameworks.txt',
    'llms-frontend-cli.txt',
    'api-index.json',
    'packages.json',
    'SKILL.md',
    'AGENTS.md',
    'CLAUDE.md',
    'cursorrules.txt',
  ];
  for (const llmFile of aiStageFiles) {
    const srcLlm = path.join(rootDir, 'public', llmFile);
    if (fs.existsSync(srcLlm)) {
      fs.copyFileSync(srcLlm, path.join(llmsDir, llmFile));
      fs.copyFileSync(srcLlm, path.join(outDir, llmFile));
    }
  }
  const srcCursorRules = path.join(rootDir, 'public', '.cursorrules');
  if (fs.existsSync(srcCursorRules)) {
    fs.copyFileSync(srcCursorRules, path.join(outDir, '.cursorrules'));
  }

  // 3. Copy examples/** if present
  copyRecursiveFiltered(path.join(rootDir, 'examples'), path.join(outDir, 'examples'));

  // 4. Copy package build/test/benchmark/release scripts
  const scriptsOut = path.join(outDir, 'scripts');
  fs.mkdirSync(scriptsOut, { recursive: true });
  for (const scriptName of PUBLIC_SCRIPTS) {
    const srcScript = path.join(rootDir, 'scripts', scriptName);
    if (fs.existsSync(srcScript)) {
      fs.copyFileSync(srcScript, path.join(scriptsOut, scriptName));
    }
  }

  // 5. Copy package-only test suites (excluding website docs-examples.test.ts)
  const testsOut = path.join(outDir, 'tests');
  fs.mkdirSync(testsOut, { recursive: true });
  for (const testName of PUBLIC_TESTS) {
    const srcTest = path.join(rootDir, 'tests', testName);
    if (fs.existsSync(srcTest)) {
      fs.copyFileSync(srcTest, path.join(testsOut, testName));
    }
  }

  // 6. Copy root OSS governance & audit files
  for (const fileName of ROOT_OSS_FILES) {
    const srcFile = path.join(rootDir, fileName);
    if (fs.existsSync(srcFile)) {
      fs.copyFileSync(srcFile, path.join(outDir, fileName));
    }
  }
  if (fs.existsSync(path.join(rootDir, ' tsconfig.base.json'.trim()))) {
    fs.copyFileSync(
      path.join(rootDir, 'tsconfig.base.json'),
      path.join(outDir, 'tsconfig.base.json')
    );
  }

  // 7. Copy .github issue/PR templates and write public CI + Publish workflows
  copyRecursiveFiltered(
    path.join(rootDir, '.github', 'ISSUE_TEMPLATE'),
    path.join(outDir, '.github', 'ISSUE_TEMPLATE')
  );
  const prTemplate = path.join(rootDir, '.github', 'PULL_REQUEST_TEMPLATE.md');
  if (fs.existsSync(prTemplate)) {
    fs.mkdirSync(path.join(outDir, '.github'), { recursive: true });
    fs.copyFileSync(prTemplate, path.join(outDir, '.github', 'PULL_REQUEST_TEMPLATE.md'));
    fs.copyFileSync(prTemplate, path.join(outDir, '.github', 'pull_request_template.md'));
  }
  const workflowsOut = path.join(outDir, '.github', 'workflows');
  fs.mkdirSync(workflowsOut, { recursive: true });
  fs.writeFileSync(path.join(workflowsOut, 'ci.yml'), buildPublicCiWorkflow(), 'utf8');
  fs.writeFileSync(
    path.join(workflowsOut, 'publish-packages.yml'),
    buildPublicPublishWorkflow(),
    'utf8'
  );
  const liveDbWorkflowSrc = path.join(rootDir, '.github', 'workflows', 'live-db-ci.yml');
  if (fs.existsSync(liveDbWorkflowSrc)) {
    fs.copyFileSync(liveDbWorkflowSrc, path.join(workflowsOut, 'live-db-ci.yml'));
  }

  // 8. Write clean public package.json, vitest.config.ts, .gitignore, and README.md
  const publicPkgJson = buildPublicRootPackageJson();
  fs.writeFileSync(
    path.join(outDir, 'package.json'),
    `${JSON.stringify(publicPkgJson, null, 2)}\n`,
    'utf8'
  );
  fs.writeFileSync(path.join(outDir, 'vitest.config.ts'), buildPublicVitestConfig(), 'utf8');
  fs.writeFileSync(path.join(outDir, 'README.md'), buildPublicReadme(), 'utf8');
  fs.writeFileSync(
    path.join(outDir, '.gitignore'),
    ['node_modules/', '.env', '.env.*', '!.env.example', '.DS_Store', '*.log', ''].join('\n'),
    'utf8'
  );

  const stagedPackages = findAllWorkspacePackages(path.join(outDir, 'packages'));
  return {
    outDir,
    stagedPackageCount: stagedPackages.length,
    excludedPrivateWebsite: !fs.existsSync(path.join(outDir, 'src')),
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const args = process.argv.slice(2);
  const outIdx = args.indexOf('--out');
  const targetDir =
    outIdx >= 0 && args[outIdx + 1]
      ? path.resolve(process.cwd(), args[outIdx + 1])
      : path.join(rootDir, '.public-repo-stage');

  const summary = stagePublicRepository(targetDir);
  console.log(
    `[sea-auth] Staged public repository payload at ${summary.outDir} (${summary.stagedPackageCount} packages · excludedPrivateWebsite=${summary.excludedPrivateWebsite})`
  );
}
