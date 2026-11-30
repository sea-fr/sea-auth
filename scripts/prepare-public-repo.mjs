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
  '.env.example',
  'SEA_AUTH_FEATURE_MATRIX.md',
  'FORGEJS_INTEGRATION_AUDIT.md',
  'ZEE_INTEGRATION_AUDIT.md',
  'SEA_AUTH_FRAMEWORK_ADAPTER_CONTRACT.md',
  'FRAMEWORK_INTEGRATION_GAP_ANALYSIS.md',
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
  'orm-types.test.ts',
  'database-contract.test.ts',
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
      'Sea Auth — Lightweight, modular, TypeScript-first authentication & multi-tenant RBAC monorepo (32 packages).',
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
      bench: 'node scripts/benchmark-phase8.mjs',
      'bench:db': 'node scripts/benchmark-adapters.mjs',
      'release:check': 'node scripts/verify-release.mjs',
      'release:publish:dry-run': 'node scripts/publish-packages.mjs --target both --dry-run',
      'release:publish:npm': 'node scripts/publish-packages.mjs --target npm --confirm',
      'release:publish:github': 'node scripts/publish-packages.mjs --target github --confirm',
      'release:publish:all': 'node scripts/publish-packages.mjs --target both --confirm',
    },
    dependencies: {
      '@noble/hashes': privatePkg.dependencies['@noble/hashes'],
    },
    devDependencies: {
      '@types/express': privatePkg.devDependencies['@types/express'] || '^4.17.21',
      '@types/node': privatePkg.devDependencies['@types/node'],
      'drizzle-orm': privatePkg.devDependencies['drizzle-orm'],
      esbuild: privatePkg.devDependencies.esbuild,
      express: privatePkg.dependencies.express || '^4.21.2',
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
      '@sea-auth/rbac': path.resolve(rootDir, 'packages/rbac/src/index.ts'),
      '@sea-auth/client': path.resolve(rootDir, 'packages/client/src/index.ts'),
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

      - name: Build all 32 workspace packages
        run: npm run build:packages

      - name: Run strict TypeScript typechecking across all 32 packages
        run: npm run lint

      - name: Run unit, integration, and OWASP adversarial test suites
        run: npm run test

      - name: Verify 32-package release readiness
        run: npm run release:check

      - name: Run separated performance benchmarks
        run: npm run bench && npm run bench:db
`;
}

function buildPublicPublishWorkflow() {
  return `name: Publish Packages to npm & GitHub Packages

on:
  release:
    types: [published]
  push:
    tags:
      - 'v*'
  workflow_dispatch:
    inputs:
      target:
        description: 'Target registry (npm, github, or both)'
        required: true
        default: 'both'
        type: choice
        options:
          - both
          - npm
          - github
      dry_run:
        description: 'Run in dry-run verification mode without publishing'
        required: true
        default: false
        type: boolean

permissions:
  contents: read
  packages: write
  id-token: write

jobs:
  publish-npm:
    name: Publish 32 Packages to npm Registry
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

      - name: Upgrade npm to latest
        run: npm install -g npm@latest

      - name: Install dependencies & build packages
        run: npm install --legacy-peer-deps && npm run build:packages && npm run release:check

      - name: Publish 32 packages in topological order to npm
        env:
          NODE_AUTH_TOKEN: \${{ secrets.NPM_TOKEN }}
        run: |
          if [ "\${{ inputs.dry_run }}" = "true" ]; then
            node scripts/publish-packages.mjs --target npm --dry-run
          else
            node scripts/publish-packages.mjs --target npm --confirm --provenance
          fi

  publish-github-packages:
    name: Publish 32 Packages to GitHub Packages (npm.pkg.github.com)
    if: \${{ github.event_name != 'workflow_dispatch' || inputs.target == 'github' || inputs.target == 'both' }}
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

      - name: Upgrade npm to latest
        run: npm install -g npm@latest

      - name: Install dependencies & build packages
        run: npm install --legacy-peer-deps && npm run build:packages && npm run release:check

      - name: Publish 32 packages in topological order to GitHub Packages
        env:
          NODE_AUTH_TOKEN: \${{ secrets.GITHUB_TOKEN }}
          GITHUB_PACKAGES_SCOPE: 'sea-fr'
        run: |
          if [ "\${{ inputs.dry_run }}" = "true" ]; then
            node scripts/publish-packages.mjs --target github --dry-run
          else
            node scripts/publish-packages.mjs --target github --confirm --no-provenance
          fi
`;
}

function buildPublicReadme() {
  return `# Sea Auth (\`https://github.com/sea-fr/sea-auth\`)

**Authentication Made Simple, Security Made Powerful.**

Sea Auth is a lightweight, TypeScript-first, framework-agnostic, and database-agnostic authentication & multi-tenant RBAC library across **32 modular packages** (\`v0.1.0\`, MIT License).

---

## Quick Start

\`\`\`bash
npm install sea-auth @sea-auth/seakit @sea-auth/drizzle @sea-auth/client
\`\`\`

\`\`\`ts
import { SeaAuth, createMemoryAdapter } from 'sea-auth';
import { rbacPlugin } from '@sea-auth/rbac';

export const auth = SeaAuth({
  secret: process.env.SEA_AUTH_SECRET!,
  trustedOrigins: ['https://app.example.com'],
  database: createMemoryAdapter(),
  plugins: [rbacPlugin()],
});

await auth.init();
\`\`\`

---

## 32 Workspace Packages

| Category | Packages |
| :--- | :--- |
| **Core & Abstraction** | \`sea-auth\`, \`@sea-auth/adapters\`, \`@sea-auth/http\` |
| **Native Database Drivers** | \`@sea-auth/sqlite\`, \`@sea-auth/postgres\`, \`@sea-auth/mysql\`, \`@sea-auth/mongodb\`, \`@sea-auth/redis\` |
| **ORM Integrations** | \`@sea-auth/drizzle\`, \`@sea-auth/prisma\` |
| **10 Framework Integrations** | \`@sea-auth/seakit\`, \`@sea-auth/sveltekit\`, \`@sea-auth/nextjs\`, \`@sea-auth/nuxt\`, \`@sea-auth/hono\`, \`@sea-auth/elysia\`, \`@sea-auth/express\`, \`@sea-auth/fastify\`, \`@sea-auth/forge-fr\`, \`@sea-auth/zee\` |
| **Auth Plugins & OAuth** | \`@sea-auth/oauth\`, \`@sea-auth/google\`, \`@sea-auth/github\`, \`@sea-auth/microsoft\`, \`@sea-auth/facebook\`, \`@sea-auth/magic-link\`, \`@sea-auth/otp\`, \`@sea-auth/two-factor\`, \`@sea-auth/passkey\` |
| **Authorization, Client & CLI** | \`@sea-auth/rbac\`, \`@sea-auth/client\`, \`@sea-auth/cli\` |

---

## Documentation & AI Agent Endpoints

- **Documentation & Roadmap**: [\`docs/\`](./docs)
- **GitHub Sync & npm Publish Plan**: [\`docs/GITHUB_SYNC_AND_NPM_PUBLISH_PLAN.md\`](./docs/GITHUB_SYNC_AND_NPM_PUBLISH_PLAN.md)
- **Feature & Competitor Matrix**: [\`SEA_AUTH_FEATURE_MATRIX.md\`](./SEA_AUTH_FEATURE_MATRIX.md)
- **AI Agent Index (\`llm.txt\`)**: [\`docs/llms/llm.txt\`](./docs/llms/llm.txt)
- **AI Agent Full Corpus (\`llm-full.txt\`)**: [\`docs/llms/llm-full.txt\`](./docs/llms/llm-full.txt)

---

## Verification & Benchmarks

\`\`\`bash
npm run build:packages
npm run lint
npm run test
npm run release:check
npm run bench
\`\`\`

---

## Security & License

- **Security Policy**: See [\`SECURITY.md\`](./SECURITY.md)
- **Contributing Guide**: See [\`CONTRIBUTING.md\`](./CONTRIBUTING.md)
- **Code of Conduct**: See [\`CODE_OF_CONDUCT.md\`](./CODE_OF_CONDUCT.md)
- **License**: [MIT](./LICENSE)
`;
}

export function stagePublicRepository(outDir = path.join(rootDir, '.public-repo-stage')) {
  if (fs.existsSync(outDir)) {
    fs.rmSync(outDir, { recursive: true, force: true });
  }
  fs.mkdirSync(outDir, { recursive: true });

  // 1. Copy packages/** (excluding node_modules)
  copyRecursiveFiltered(path.join(rootDir, 'packages'), path.join(outDir, 'packages'));

  // 2. Copy docs/** and attach llm.txt / llm-full.txt under docs/llms/ and root
  copyRecursiveFiltered(path.join(rootDir, 'docs'), path.join(outDir, 'docs'));
  const llmsDir = path.join(outDir, 'docs', 'llms');
  fs.mkdirSync(llmsDir, { recursive: true });
  for (const llmFile of ['llm.txt', 'llm-full.txt', 'llms.txt', 'llms-full.txt']) {
    const srcLlm = path.join(rootDir, 'public', llmFile);
    if (fs.existsSync(srcLlm)) {
      fs.copyFileSync(srcLlm, path.join(llmsDir, llmFile));
      fs.copyFileSync(srcLlm, path.join(outDir, llmFile));
    }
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
  }
  const workflowsOut = path.join(outDir, '.github', 'workflows');
  fs.mkdirSync(workflowsOut, { recursive: true });
  fs.writeFileSync(path.join(workflowsOut, 'ci.yml'), buildPublicCiWorkflow(), 'utf8');
  fs.writeFileSync(
    path.join(workflowsOut, 'publish-packages.yml'),
    buildPublicPublishWorkflow(),
    'utf8'
  );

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
