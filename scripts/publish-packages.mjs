#!/usr/bin/env node
/**
 * Topological Multi-Registry Package Publisher for Sea Auth (45 Workspace Packages)
 *
 * Publishes Sea Auth packages in strict topological dependency order from the
 * public open-source repository (https://github.com/sea-fr/sea-auth) to:
 *   1. npm Registry (https://registry.npmjs.org/) using `npm stage publish` by default
 *      (npm's 2FA-deferred Staged Publishing area, supporting `E_STAGE_REQUIRED` tokens)
 *   2. GitHub Packages Registry (https://npm.pkg.github.com/)
 *
 * Respects npm's 25-package per 24-hour rate limit by organizing the 45 topological
 * packages into two dependency-safe waves (<= 25 packages each) and checking the
 * live registry + npm staging area first so already-published or already-staged
 * versions never consume the 24-hour quota:
 *   - Wave 1 (23 packages, Day 1): Core, Bridges, RBAC, Client, all 8 DB adapters,
 *     Drizzle, Prisma, OAuth, Magic Link, OTP, Two-Factor, Passkey, API Keys, JWT, Audit.
 *   - Wave 2 (22 packages, Day 2 / +24h): Enterprise SAML/SCIM/Admin, React/Svelte/Vue/UI,
 *     Social OAuth Providers (Google, GitHub, Microsoft, Facebook), all 10 Framework
 *     Integrations, and Developer CLI.
 *   - Auto Mode (`--wave auto --max-packages 25`, default for npm): Inspects the live
 *     registry and staged queue, skips any package whose version is already published or
 *     staged, and stages at most 25 remaining packages in a single 24-hour run.
 */
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { findAllWorkspacePackages, verifyWorkspaceReleaseReadiness } from './verify-release.mjs';

export const NPM_DAILY_PACKAGE_LIMIT = 25;
export const DEFAULT_NPM_PUBLISH_TAG = 'latest';
export const DEFAULT_NPM_STAGE_PUBLISH = true;

/**
 * 4-Tier topological dependency order ensuring every upstream dependency is published
 * and resolvable before any downstream dependent package is published.
 */
export const TOPOLOGICAL_PUBLISH_TIERS = [
  {
    tier: 1,
    wave: 1,
    label: 'Core Engine',
    packages: ['sea-auth'],
  },
  {
    tier: 2,
    wave: 1,
    label: 'Database Contract, HTTP Bridge, Standalone RBAC & Client SDK',
    packages: [
      '@sea-auth/adapters',
      '@sea-auth/http',
      '@sea-auth/rbac',
      '@sea-auth/client',
    ],
  },
  {
    tier: 3,
    wave: 1,
    label: 'Native & Edge Database Drivers, ORM Integrations & Core Auth/Security Plugins',
    packages: [
      '@sea-auth/sqlite',
      '@sea-auth/postgres',
      '@sea-auth/mysql',
      '@sea-auth/mongodb',
      '@sea-auth/redis',
      '@sea-auth/d1',
      '@sea-auth/libsql',
      '@sea-auth/upstash',
      '@sea-auth/drizzle',
      '@sea-auth/prisma',
      '@sea-auth/oauth',
      '@sea-auth/magic-link',
      '@sea-auth/otp',
      '@sea-auth/two-factor',
      '@sea-auth/passkey',
      '@sea-auth/api-keys',
      '@sea-auth/jwt',
      '@sea-auth/audit',
    ],
  },
  {
    tier: 4,
    wave: 2,
    label: 'Enterprise SSO/SCIM/Admin, Reactive UI Hooks, OAuth Providers, 10 Frameworks, UI Kit & CLI',
    packages: [
      '@sea-auth/saml',
      '@sea-auth/scim',
      '@sea-auth/admin',
      '@sea-auth/react',
      '@sea-auth/svelte',
      '@sea-auth/vue',
      '@sea-auth/google',
      '@sea-auth/github',
      '@sea-auth/microsoft',
      '@sea-auth/facebook',
      '@sea-auth/seakit',
      '@sea-auth/sveltekit',
      '@sea-auth/nextjs',
      '@sea-auth/nuxt',
      '@sea-auth/hono',
      '@sea-auth/elysia',
      '@sea-auth/express',
      '@sea-auth/fastify',
      '@sea-auth/forge-fr',
      '@sea-auth/zee',
      '@sea-auth/ui',
      '@sea-auth/cli',
    ],
  },
];

/**
 * Explicit 2-Wave schedule guaranteeing each wave stays strictly under the 25-package
 * per 24-hour npm publication limit (Wave 1 = 23 packages, Wave 2 = 22 packages).
 */
export const NPM_PUBLISH_WAVES = [
  {
    wave: 1,
    id: 'wave-1',
    label: 'Wave 1 (Day 1 · 23 Packages <= 25/24h limit): Core, Bridges, DBs, ORMs & Core Auth Plugins',
    packages: TOPOLOGICAL_PUBLISH_TIERS.filter((t) => t.wave === 1).flatMap((t) => t.packages),
  },
  {
    wave: 2,
    id: 'wave-2',
    label: 'Wave 2 (Day 2 / +24h · 22 Packages <= 25/24h limit): Enterprise SSO, Frontend Kits, Providers, 10 Frameworks & CLI',
    packages: TOPOLOGICAL_PUBLISH_TIERS.filter((t) => t.wave === 2).flatMap((t) => t.packages),
  },
];

export function getTopologicalPublishOrder() {
  const allPackages = findAllWorkspacePackages();
  const byName = new Map(allPackages.map((p) => [p.name, p]));
  const ordered = [];

  for (const group of TOPOLOGICAL_PUBLISH_TIERS) {
    for (const pkgName of group.packages) {
      const found = byName.get(pkgName);
      if (!found) {
        throw new Error(`Topological tier references missing workspace package: ${pkgName}`);
      }
      ordered.push({
        tier: group.tier,
        wave: group.wave,
        tierLabel: group.label,
        ...found,
      });
      byName.delete(pkgName);
    }
  }

  for (const leftover of byName.values()) {
    ordered.push({
      tier: 5,
      wave: 2,
      tierLabel: 'Additional Workspace Packages',
      ...leftover,
    });
  }

  return ordered;
}

export function selectPackagesForWave(orderedPackages, waveMode = 'all') {
  const normalized = String(waveMode).toLowerCase();
  if (normalized === '1' || normalized === 'wave-1' || normalized === 'wave1') {
    return orderedPackages.filter((p) => p.wave === 1);
  }
  if (normalized === '2' || normalized === 'wave-2' || normalized === 'wave2') {
    return orderedPackages.filter((p) => p.wave === 2);
  }
  return orderedPackages;
}

/**
 * Resolves the effective package version for optional prerelease suffix runs.
 */
export function resolveEffectivePackageVersion(baseVersion, stagingSuffix = '') {
  const cleanSuffix = String(stagingSuffix || '').trim().replace(/^-+/, '');
  if (!cleanSuffix) {
    return baseVersion;
  }
  const baseWithoutPrerelease = String(baseVersion).split('-')[0];
  if (cleanSuffix.startsWith('staging.') || cleanSuffix === 'staging') {
    return `${baseWithoutPrerelease}-${cleanSuffix}`;
  }
  return `${baseWithoutPrerelease}-staging.${cleanSuffix}`;
}

export function parseCliArgs(argv) {
  let target = 'npm'; // 'npm' | 'staging' | 'github' | 'both'
  let confirm = false;
  let statusOnly = false;
  let onlyUnpublished = false;
  let tag = (process.env.NPM_PUBLISH_TAG || DEFAULT_NPM_PUBLISH_TAG).trim() || DEFAULT_NPM_PUBLISH_TAG;
  let stage = process.env.NPM_STAGE_PUBLISH
    ? process.env.NPM_STAGE_PUBLISH !== 'false'
    : DEFAULT_NPM_STAGE_PUBLISH; // Uses `npm stage publish` by default
  let provenance = false;
  let wave = 'auto'; // 'auto' | 'remaining' | 'wave-1' | 'wave-2' | 'all'
  let maxPackages = NPM_DAILY_PACKAGE_LIMIT;
  let delayMs = 1500;
  let checkRegistry = true;
  let otp = (process.env.NPM_OTP || '').trim();
  let stagingSuffix = (process.env.NPM_STAGING_SUFFIX || '').trim();
  let customRegistry = (process.env.NPM_STAGING_REGISTRY || '').trim();
  let npmScope = (process.env.NPM_SCOPE || '').trim().replace(/^@/, '');

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--confirm') confirm = true;
    else if (arg === '--dry-run') confirm = false;
    else if (arg === '--status' || arg === '--check-status') statusOnly = true;
    else if (arg === '--only-unpublished' || arg === '--unpublished' || arg === '--remaining') {
      onlyUnpublished = true;
    } else if (arg === '--stage' || arg === '--staging') {
      stage = true;
    } else if (arg === '--no-stage' || arg === '--direct-publish') {
      stage = false;
    } else if (arg === '--production' || arg === '--latest') {
      tag = 'latest';
    } else if (arg === '--no-provenance') provenance = false;
    else if (arg === '--provenance') provenance = true;
    else if (arg === '--no-check-registry') checkRegistry = false;
    else if (arg === '--check-registry') checkRegistry = true;
    else if (arg === '--target' && argv[i + 1]) {
      target = argv[i + 1];
      if (target === 'staging' || target === 'stage') {
        target = 'npm';
        stage = true;
      }
      i += 1;
    } else if ((arg === '--tag' || arg === '--channel') && argv[i + 1]) {
      tag = argv[i + 1].trim();
      i += 1;
    } else if (arg === '--staging-suffix' && argv[i + 1]) {
      stagingSuffix = argv[i + 1].trim();
      i += 1;
    } else if (arg === '--registry' && argv[i + 1]) {
      customRegistry = argv[i + 1].trim();
      i += 1;
    } else if (arg === '--npm-scope' && argv[i + 1]) {
      npmScope = argv[i + 1].trim().replace(/^@/, '');
      i += 1;
    } else if (arg === '--wave' && argv[i + 1]) {
      wave = argv[i + 1];
      if (['remaining', 'unpublished', 'missing'].includes(wave.toLowerCase())) {
        onlyUnpublished = true;
      }
      i += 1;
    } else if (arg === '--max-packages' && argv[i + 1]) {
      maxPackages = Math.max(1, Number.parseInt(argv[i + 1], 10) || NPM_DAILY_PACKAGE_LIMIT);
      i += 1;
    } else if (arg === '--delay-ms' && argv[i + 1]) {
      delayMs = Math.max(0, Number.parseInt(argv[i + 1], 10) || 0);
      i += 1;
    } else if (arg === '--otp' && argv[i + 1]) {
      otp = String(argv[i + 1]).trim();
      i += 1;
    }
  }

  const dryRun = !confirm;
  return {
    target,
    dryRun,
    statusOnly,
    onlyUnpublished,
    tag,
    stage,
    provenance,
    wave,
    maxPackages,
    delayMs,
    checkRegistry,
    otp,
    stagingSuffix,
    customRegistry,
    npmScope,
  };
}

/**
 * Removes deprecated `always-auth` and `nodedir` lines from `.npmrc` files generated by
 * `actions/setup-node@v4` and returns a clean environment object for child `npm` commands.
 */
export function buildCleanNpmEnv() {
  const candidateFiles = [
    process.env.NPM_CONFIG_USERCONFIG,
    process.env.npm_config_userconfig,
    path.join(os.homedir(), '.npmrc'),
    path.join(process.cwd(), '.npmrc'),
  ].filter(Boolean);

  for (const filePath of candidateFiles) {
    try {
      if (fs.existsSync(filePath)) {
        const raw = fs.readFileSync(filePath, 'utf8');
        const cleaned = raw
          .split(/\r?\n/)
          .filter((line) => !/^\s*(always-auth|nodedir)\s*=/i.test(line))
          .join('\n');
        if (cleaned !== raw) {
          fs.writeFileSync(filePath, cleaned, 'utf8');
        }
      }
    } catch {
      // Ignore read-only config files
    }
  }

  const env = { ...process.env };
  for (const key of Object.keys(env)) {
    if (/^npm_config_(always[-_]auth|nodedir)$/i.test(key)) {
      delete env[key];
    }
  }
  return env;
}

/**
 * Resolves the CLI runner for `npm stage publish`.
 * - If global `npm` supports `npm stage` (npm v12+), uses `npm` directly.
 * - If global `npm` is older (e.g. npm v10), uses `npx -y npm@latest` so `npm stage publish` works seamlessly.
 */
let cachedNpmStageRunner = null;
export function resolveNpmStageRunner(cleanEnv) {
  if (cachedNpmStageRunner) return cachedNpmStageRunner;
  const check = spawnSync('npm', ['stage', '--help'], {
    stdio: 'pipe',
    encoding: 'utf8',
    env: cleanEnv,
  });
  if (check.status === 0) {
    cachedNpmStageRunner = { cmd: 'npm', baseArgs: [] };
  } else {
    cachedNpmStageRunner = { cmd: 'npx', baseArgs: ['-y', 'npm@latest'] };
  }
  return cachedNpmStageRunner;
}

function sleepSync(ms) {
  if (ms <= 0) return;
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/**
 * Checks whether `pkgName@version` is already published on the target registry so that
 * re-runs or Wave 2 runs never waste the 25-package/24h npm quota on already-published packages.
 */
function isPackageVersionPublishedOnRegistry(pkgName, version, registryUrl, cleanEnv) {
  const res = spawnSync(
    'npm',
    ['view', `${pkgName}@${version}`, 'version', '--registry', registryUrl, '--loglevel=error'],
    {
      stdio: 'pipe',
      encoding: 'utf8',
      env: cleanEnv,
    }
  );
  if (res.status !== 0) return false;
  return (res.stdout || '').trim() === version;
}

/**
 * Queries `npm stage list --json` once to discover any `pkgName@version` already staged
 * in npm's staging area so re-runs skip already-staged packages cleanly.
 */
function fetchAlreadyStagedSet(registryUrl, cleanEnv) {
  const stagedSet = new Set();
  try {
    const runner = resolveNpmStageRunner(cleanEnv);
    const res = spawnSync(
      runner.cmd,
      [...runner.baseArgs, 'stage', 'list', '--json', '--registry', registryUrl, '--loglevel=error'],
      {
        stdio: 'pipe',
        encoding: 'utf8',
        env: cleanEnv,
      }
    );
    if (res.status === 0 && res.stdout) {
      const items = JSON.parse(res.stdout);
      if (Array.isArray(items)) {
        for (const item of items) {
          const name = item.package || item.name;
          const ver = item.version;
          if (name && ver) {
            stagedSet.add(`${name}@${ver}`);
          }
        }
      }
    }
  } catch {
    // Ignore if token or registry does not support stage list
  }
  return stagedSet;
}

function rewriteInternalDependencyVersions(depMap, effectiveVersion, npmScope = '') {
  if (!depMap || typeof depMap !== 'object') return;
  for (const depName of Object.keys(depMap)) {
    if (depName === 'sea-auth' || depName.startsWith('@sea-auth/')) {
      const currentVal = depMap[depName];
      const nextVer = effectiveVersion ? `^${effectiveVersion}` : currentVal;
      if (npmScope && depName.startsWith('@sea-auth/')) {
        const subName = depName.slice('@sea-auth/'.length);
        delete depMap[depName];
        depMap[`@${npmScope}/${subName}`] = nextVer;
      } else if (effectiveVersion) {
        depMap[depName] = nextVer;
      }
    }
  }
}

/**
 * Extracts concise `npm error` / `ERR!` lines from stderr/stdout so the root cause
 * appears on Line 1 instead of being buried under 60 lines of `npm notice Tarball Contents`.
 */
export function extractNpmErrorSummary(stderr = '', stdout = '') {
  const combined = `${stderr}\n${stdout}`;
  const lines = combined
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);

  const errorLines = lines.filter(
    (line) =>
      /^npm (error|ERR!)/i.test(line) &&
      !/A complete log of this run can be found in/i.test(line)
  );

  if (errorLines.length > 0) {
    return errorLines.join('\n');
  }

  const nonNoticeLines = lines.filter(
    (line) => !/^npm (notice|warn Unknown (user|env) config)/i.test(line)
  );
  return nonNoticeLines.slice(-20).join('\n') || combined.trim();
}

function formatNpmDiagnosticHint(pkgName, errorSummary) {
  if (/E401|ENEEDAUTH|Unable to authenticate|authentication token/i.test(errorSummary)) {
    return [
      `\n[Diagnostic Hint — Authentication (E401 / ENEEDAUTH)]`,
      `  1. Verify that secret NPM_TOKEN in GitHub Actions contains a valid npm token (starts with "npm_").`,
      `  2. Ensure the token has not expired or been revoked on https://www.npmjs.com/settings/~/tokens.`,
    ].join('\n');
  }
  if (/E403/i.test(errorSummary)) {
    return [
      `\n[Diagnostic Hint — Permission / Scope / Package Name (E403)]`,
      `  npm returned 403 Forbidden while publishing/staging "${pkgName}". Common causes:`,
      `  1. Granular Token Scope: In npmjs.com -> Access Tokens, ensure your token grants "Read and write"`,
      `     to "All packages" (so both unscoped "sea-auth" and scoped "@sea-auth/*" are allowed).`,
      `  2. @sea-auth Organization: If staging "@sea-auth/*" fails with E403/E404, make sure the`,
      `     "sea-auth" Organization exists on https://www.npmjs.com/org/create (Free Unlimited Public Packages).`,
      `  3. Unscoped name collision: If npm blocks unscoped "sea-auth" due to similarity with another package`,
      `     or you want to stage under your own npm username/org scope first, pass --npm-scope <your-scope>.`,
    ].join('\n');
  }
  if (/E404/i.test(errorSummary) && pkgName.startsWith('@')) {
    const scopeName = pkgName.split('/')[0];
    return [
      `\n[Diagnostic Hint — Scope Not Found (E404) for ${scopeName}]`,
      `  The scope/organization "${scopeName}" does not exist on npmjs.com yet, or NPM_TOKEN lacks write access.`,
      `  -> Create the free public organization "${scopeName.replace(/^@/, '')}" at https://www.npmjs.com/org/create`,
      `     OR stage under your personal npm username scope using: --npm-scope <your-npm-username>`,
    ].join('\n');
  }
  return '';
}

function formatEotpRemediationMessage(pkgName) {
  return [
    `\n================================================================================`,
    `[sea-auth] npm EOTP Error while publishing "${pkgName}"`,
    `================================================================================`,
    `Use \`npm stage publish\` (--stage, enabled by default) to stage packages in CI`,
    `without an interactive 2FA prompt, then approve them on npmjs.com or via`,
    `\`npm stage approve <stage-id>\`.`,
    `================================================================================\n`,
  ].join('\n');
}

export function resolveEffectivePackageName(pkgName, registryLabel, dryRun, npmScope = '') {
  const ghOwner = process.env.GITHUB_PACKAGES_SCOPE || 'sea-fr';
  if (registryLabel === 'github' && !dryRun && ghOwner) {
    return `@${ghOwner}/${
      pkgName.startsWith('@sea-auth/')
        ? `sea-auth-${pkgName.slice('@sea-auth/'.length)}`
        : 'sea-auth'
    }`;
  }
  if (registryLabel.startsWith('npm') && npmScope) {
    return pkgName.startsWith('@sea-auth/')
      ? `@${npmScope}/${pkgName.slice('@sea-auth/'.length)}`
      : `@${npmScope}/sea-auth`;
  }
  return pkgName;
}

/**
 * Concurrently checks the live npm registry (via HTTP GET on registry.npmjs.org) for all
 * packages in ~0.5s so both `--status`, `--dry-run`, `--wave remaining`, and live runs
 * know exactly which package versions are already published without wasting quota.
 */
export async function fetchPublishedSetFromRegistry({
  packages,
  registryUrl,
  registryLabel,
  dryRun = false,
  stagingSuffix = '',
  npmScope = '',
}) {
  const publishedSet = new Set();
  if (!/^https:\/\/registry\.npmjs\.org\/?$/i.test(registryUrl)) {
    return publishedSet;
  }

  const normalizedBase = registryUrl.replace(/\/+$/, '');
  await Promise.all(
    packages.map(async (pkgItem) => {
      const effectiveName = resolveEffectivePackageName(
        pkgItem.name,
        registryLabel,
        dryRun,
        npmScope
      );
      const effectiveVersion = resolveEffectivePackageVersion(pkgItem.version, stagingSuffix);
      const encodedName = effectiveName.startsWith('@')
        ? `@${encodeURIComponent(effectiveName.slice(1))}`
        : encodeURIComponent(effectiveName);

      try {
        const res = await fetch(`${normalizedBase}/${encodedName}`, {
          headers: { accept: 'application/vnd.npm.install-v1+json, application/json' },
        });
        if (!res.ok) return;
        const data = await res.json();
        if (data?.versions && Object.prototype.hasOwnProperty.call(data.versions, effectiveVersion)) {
          publishedSet.add(`${effectiveName}@${effectiveVersion}`);
        }
      } catch {
        // Fall back gracefully to per-package check if network request fails
      }
    })
  );

  return publishedSet;
}

function publishSinglePackageToRegistry({
  pkgItem,
  registryUrl,
  registryLabel,
  dryRun,
  tag,
  stage,
  provenance,
  checkRegistry,
  otp,
  stagingSuffix,
  npmScope,
  alreadyPublishedSet,
  alreadyStagedSet,
  cleanEnv,
}) {
  const effectiveName = resolveEffectivePackageName(
    pkgItem.name,
    registryLabel,
    dryRun,
    npmScope
  );
  const effectiveVersion = resolveEffectivePackageVersion(pkgItem.version, stagingSuffix);
  const pkgSpecKey = `${effectiveName}@${effectiveVersion}`;
  const useNpmStageCommand = Boolean(stage && registryLabel.startsWith('npm'));

  if (checkRegistry) {
    if (alreadyPublishedSet && alreadyPublishedSet.has(pkgSpecKey)) {
      return {
        status: 'SKIPPED_ALREADY_ON_REGISTRY',
        registry: registryLabel,
        package: effectiveName,
        version: effectiveVersion,
        tag,
        countedTowardQuota: false,
      };
    }
    if (!dryRun) {
      if (alreadyStagedSet && alreadyStagedSet.has(pkgSpecKey)) {
        return {
          status: 'SKIPPED_ALREADY_STAGED',
          registry: registryLabel,
          package: effectiveName,
          version: effectiveVersion,
          tag,
          countedTowardQuota: false,
        };
      }
      if (
        (!alreadyPublishedSet || !/^https:\/\/registry\.npmjs\.org\/?$/i.test(registryUrl)) &&
        isPackageVersionPublishedOnRegistry(effectiveName, effectiveVersion, registryUrl, cleanEnv)
      ) {
        return {
          status: 'SKIPPED_ALREADY_ON_REGISTRY',
          registry: registryLabel,
          package: effectiveName,
          version: effectiveVersion,
          tag,
          countedTowardQuota: false,
        };
      }
    }
  }

  const isOfficialNpmRegistry = /^https:\/\/registry\.npmjs\.org\/?$/i.test(registryUrl);
  const useProvenance = Boolean(!dryRun && provenance && registryLabel.startsWith('npm') && isOfficialNpmRegistry);

  const invokePublish = (asStagePublish, withProvenance) => {
    const runner = asStagePublish
      ? resolveNpmStageRunner(cleanEnv)
      : { cmd: 'npm', baseArgs: [] };
    const subcommands = asStagePublish ? ['stage', 'publish'] : ['publish'];
    const args = [
      ...runner.baseArgs,
      ...subcommands,
      '--access',
      'public',
      '--registry',
      registryUrl,
      '--tag',
      tag,
      '--loglevel=error',
    ];
    if (dryRun) {
      args.push('--dry-run');
    } else {
      if (withProvenance) {
        args.push('--provenance');
      }
      if (otp && registryLabel.startsWith('npm')) {
        args.push('--otp', otp);
      }
    }
    return spawnSync(runner.cmd, args, {
      cwd: pkgItem.dir,
      stdio: 'pipe',
      encoding: 'utf8',
      env: cleanEnv,
    });
  };

  const pkgJsonPath = path.join(pkgItem.dir, 'package.json');
  const originalContent = fs.readFileSync(pkgJsonPath, 'utf8');
  let modifiedPackageJson = false;

  const ghRepo = (process.env.GITHUB_REPOSITORY || '').trim();

  try {
    if (
      registryLabel === 'github' ||
      effectiveName !== pkgItem.name ||
      effectiveVersion !== pkgItem.version ||
      Boolean(ghRepo)
    ) {
      const parsed = JSON.parse(originalContent);
      if (effectiveName !== pkgItem.name) {
        parsed.name = effectiveName;
      }
      if (registryLabel === 'github') {
        parsed.publishConfig = {
          access: 'public',
          registry: registryUrl,
        };
      }
      if (ghRepo && parsed.repository && typeof parsed.repository === 'object') {
        parsed.repository.url = `git+https://github.com/${ghRepo}.git`;
      }
      if (effectiveVersion !== pkgItem.version || npmScope) {
        parsed.version = effectiveVersion;
        rewriteInternalDependencyVersions(parsed.dependencies, effectiveVersion, npmScope);
        rewriteInternalDependencyVersions(parsed.peerDependencies, effectiveVersion, npmScope);
        rewriteInternalDependencyVersions(parsed.optionalDependencies, effectiveVersion, npmScope);
      }
      fs.writeFileSync(pkgJsonPath, `${JSON.stringify(parsed, null, 2)}\n`, 'utf8');
      modifiedPackageJson = true;
    }

    let activeStageMode = useNpmStageCommand;
    let res = invokePublish(activeStageMode, useProvenance);

    // If direct `npm publish` was requested (--no-stage) but the token requires `npm stage publish`
    // (E_STAGE_REQUIRED), automatically switch to `npm stage publish`!
    if (
      res.status !== 0 &&
      !activeStageMode &&
      registryLabel.startsWith('npm') &&
      /E_STAGE_REQUIRED|npm stage publish|only publish to a staging area/i.test(
        `${res.stderr || ''}\n${res.stdout || ''}`
      )
    ) {
      console.warn(
        `[sea-auth] Token requires npm Staged Publishing (E_STAGE_REQUIRED) for ${effectiveName}; switching to \`npm stage publish\`...`
      );
      activeStageMode = true;
      res = invokePublish(true, useProvenance);
    }

    // If provenance generation fails, retry without --provenance
    if (
      res.status !== 0 &&
      useProvenance &&
      /provenance|sigstore|id-token|EUSAGE|E422|repository.*match|visibility/i.test(
        `${res.stderr || ''}\n${res.stdout || ''}`
      )
    ) {
      console.warn(
        `[sea-auth] Provenance attestation not available for ${effectiveName}; retrying without --provenance...`
      );
      res = invokePublish(activeStageMode, false);
    }

    const stderr = res.stderr || '';
    const stdout = res.stdout || '';
    const combinedOutput = `${stderr}\n${stdout}`;

    if (res.status !== 0) {
      if (
        /already exists as a staged version|already staged|previously published versions|cannot publish over|EPUBLISHCONFLICT|E409/i.test(
          combinedOutput
        )
      ) {
        return {
          status: activeStageMode ? 'SKIPPED_ALREADY_STAGED' : 'SKIPPED_ALREADY_PUBLISHED',
          registry: registryLabel,
          package: effectiveName,
          version: effectiveVersion,
          tag,
          countedTowardQuota: false,
        };
      }
      if (/429|too many|rate limit/i.test(combinedOutput)) {
        return {
          status: 'DEFERRED_NPM_24H_QUOTA_REACHED',
          registry: registryLabel,
          package: effectiveName,
          version: effectiveVersion,
          tag,
          countedTowardQuota: false,
          rateLimited: true,
        };
      }
      if (/code EOTP|one-time password|npmjs\.com\/auth\/cli/i.test(combinedOutput)) {
        console.error(formatEotpRemediationMessage(effectiveName));
        throw new Error(
          `npm publish rejected with EOTP (2FA required) on ${effectiveName}. Run with --stage (\`npm stage publish\`) to stage without 2FA.`
        );
      }

      const errorSummary = extractNpmErrorSummary(stderr, stdout);
      const diagnosticHint = formatNpmDiagnosticHint(effectiveName, errorSummary);
      const cmdDesc = activeStageMode ? 'npm stage publish' : 'npm publish';
      throw new Error(
        `Failed to run \`${cmdDesc}\` for ${effectiveName}@${effectiveVersion} (tag=${tag}) to ${registryLabel} (exit ${res.status}):\n${errorSummary}${diagnosticHint}`
      );
    }

    const actionVerb = activeStageMode ? 'STAGED' : 'PUBLISHED';
    return {
      status: dryRun ? `DRY_RUN_${actionVerb} (@${tag})` : `${actionVerb} (@${tag})`,
      registry: registryLabel,
      package: effectiveName,
      version: effectiveVersion,
      tag,
      countedTowardQuota: true,
    };
  } finally {
    if (modifiedPackageJson) {
      fs.writeFileSync(pkgJsonPath, originalContent, 'utf8');
    }
  }
}

async function runCli() {
  const cleanEnv = buildCleanNpmEnv();
  const options = parseCliArgs(process.argv.slice(2));
  const allOrdered = getTopologicalPublishOrder();

  if (options.statusOnly) {
    const npmRegistryUrl = options.customRegistry || 'https://registry.npmjs.org/';
    const publishedSet = await fetchPublishedSetFromRegistry({
      packages: allOrdered,
      registryUrl: npmRegistryUrl,
      registryLabel: 'npm',
      dryRun: true,
      stagingSuffix: options.stagingSuffix,
      npmScope: options.npmScope,
    });
    const rows = allOrdered.map((pkgItem) => {
      const effectiveName = resolveEffectivePackageName(
        pkgItem.name,
        'npm',
        true,
        options.npmScope
      );
      const effectiveVersion = resolveEffectivePackageVersion(
        pkgItem.version,
        options.stagingSuffix
      );
      const isPublished = publishedSet.has(`${effectiveName}@${effectiveVersion}`);
      return {
        wave: `Wave ${pkgItem.wave}`,
        tier: `Tier ${pkgItem.tier}`,
        package: effectiveName,
        version: effectiveVersion,
        status: isPublished ? 'PUBLISHED' : 'UNPUBLISHED',
      };
    });
    const publishedCount = rows.filter((r) => r.status === 'PUBLISHED').length;
    const unpublishedCount = rows.length - publishedCount;
    console.log(
      `\nSea Auth npm Registry Status (${publishedCount}/${rows.length} published · ${unpublishedCount} unpublished · registry=${npmRegistryUrl})\n`
    );
    console.table(rows);
    return;
  }

  const audit = verifyWorkspaceReleaseReadiness();
  if (audit.issues.length > 0) {
    console.error('[sea-auth] Release readiness check failed before publish:', audit.issues);
    process.exit(1);
  }

  const waveFiltered = selectPackagesForWave(allOrdered, options.wave);
  const sampleVersion = resolveEffectivePackageVersion(
    waveFiltered[0]?.version || '0.1.0',
    options.stagingSuffix
  );

  console.log(
    `\nSea Auth Topological Package Publisher (${waveFiltered.length}/${allOrdered.length} packages in wave=${options.wave}${
      options.onlyUnpublished ? ' [unpublished-only]' : ''
    } · maxPerRun=${options.maxPackages} · target=${options.target} · command=${
      options.stage ? 'npm stage publish' : 'npm publish'
    } · tag=${options.tag} · version=${sampleVersion} · mode=${
      options.dryRun ? 'DRY-RUN' : 'LIVE'
    })\n`
  );

  const registries = [];
  if (options.target === 'npm' || options.target === 'both') {
    const npmRegistryUrl = options.customRegistry || 'https://registry.npmjs.org/';
    registries.push({
      label: options.stage ? 'npm (stage publish)' : `npm (${options.tag})`,
      url: npmRegistryUrl,
      enforceDailyCap: options.wave !== 'all',
      isNpm: true,
    });
  }
  if (options.target === 'github' || options.target === 'both') {
    registries.push({
      label: 'github',
      url: 'https://npm.pkg.github.com/',
      enforceDailyCap: false,
      isNpm: false,
    });
  }

  const results = [];
  for (const reg of registries) {
    let publishedInCurrentWindow = 0;
    let rateLimitedOnRegistry = false;

    const alreadyPublishedSet =
      options.checkRegistry && reg.isNpm
        ? await fetchPublishedSetFromRegistry({
            packages: waveFiltered,
            registryUrl: reg.url,
            registryLabel: reg.label,
            dryRun: options.dryRun,
            stagingSuffix: options.stagingSuffix,
            npmScope: options.npmScope,
          })
        : new Set();

    const alreadyStagedSet =
      !options.dryRun && options.checkRegistry && reg.isNpm && options.stage
        ? fetchAlreadyStagedSet(reg.url, cleanEnv)
        : new Set();

    const targetPackages = options.onlyUnpublished
      ? waveFiltered.filter((pkgItem) => {
          const effectiveName = resolveEffectivePackageName(
            pkgItem.name,
            reg.label,
            options.dryRun,
            options.npmScope
          );
          const effectiveVersion = resolveEffectivePackageVersion(
            pkgItem.version,
            options.stagingSuffix
          );
          return !alreadyPublishedSet.has(`${effectiveName}@${effectiveVersion}`);
        })
      : waveFiltered;

    if (options.onlyUnpublished) {
      console.log(
        `[sea-auth] Filtered to ${targetPackages.length} unpublished package(s) on ${reg.label} (${alreadyPublishedSet.size} already published skipped).\n`
      );
    }

    for (const pkgItem of targetPackages) {
      const effectiveVersion = resolveEffectivePackageVersion(
        pkgItem.version,
        options.stagingSuffix
      );

      if (
        rateLimitedOnRegistry ||
        (reg.enforceDailyCap && publishedInCurrentWindow >= options.maxPackages)
      ) {
        results.push({
          wave: `Wave ${pkgItem.wave}`,
          tier: `Tier ${pkgItem.tier}`,
          package: pkgItem.name,
          version: effectiveVersion,
          tag: options.tag,
          registry: reg.label,
          status: `DEFERRED_NEXT_24H_WINDOW (limit ${options.maxPackages}/24h)`,
        });
        continue;
      }

      const outcome = publishSinglePackageToRegistry({
        pkgItem,
        registryUrl: reg.url,
        registryLabel: reg.label,
        dryRun: options.dryRun,
        tag: options.tag,
        stage: options.stage,
        provenance: options.provenance,
        checkRegistry: options.checkRegistry,
        otp: options.otp,
        stagingSuffix: options.stagingSuffix,
        npmScope: options.npmScope,
        alreadyPublishedSet,
        alreadyStagedSet,
        cleanEnv,
      });

      if (outcome.rateLimited) {
        rateLimitedOnRegistry = true;
      }
      if (outcome.countedTowardQuota) {
        publishedInCurrentWindow += 1;
        if (!options.dryRun && options.delayMs > 0) {
          sleepSync(options.delayMs);
        }
      }

      results.push({
        wave: `Wave ${pkgItem.wave}`,
        tier: `Tier ${pkgItem.tier}`,
        package: outcome.package || pkgItem.name,
        version: outcome.version,
        tag: outcome.tag,
        registry: reg.label,
        status: outcome.status,
      });
    }
  }

  console.table(results);
  console.log(
    `\nCompleted topological ${options.stage ? 'npm stage publish' : 'publish'} (${
      options.dryRun ? 'dry-run verification' : 'live execution'
    } · wave=${options.wave} · tag=${options.tag}).\n`
  );
  if (!options.dryRun && options.stage && (options.target === 'npm' || options.target === 'both')) {
    console.log(
      `Next step: Review and approve your staged packages on https://www.npmjs.com or run \`npx npm@latest stage list\` & \`npx npm@latest stage approve <stage-id>\`.\n`
    );
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  runCli().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
