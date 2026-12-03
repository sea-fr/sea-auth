#!/usr/bin/env node
/**
 * Topological Multi-Registry Package Publisher for Sea Auth (45 Workspace Packages)
 *
 * Publishes Sea Auth packages in strict topological dependency order from the
 * public open-source repository (https://github.com/sea-fr/sea-auth) to:
 *   1. npm Registry (https://registry.npmjs.org/ or custom NPM_STAGING_REGISTRY)
 *      — configured by default to publish to the `staging` dist-tag (`--tag staging`)
 *   2. GitHub Packages Registry (https://npm.pkg.github.com/)
 *
 * Respects npm's 25-package per 24-hour rate limit by organizing the 45 topological
 * packages into two dependency-safe waves (<= 25 packages each) and checking the
 * live registry first so already-published versions never consume the 24-hour quota:
 *   - Wave 1 (23 packages, Day 1): Core, Bridges, RBAC, Client, all 8 DB adapters,
 *     Drizzle, Prisma, OAuth, Magic Link, OTP, Two-Factor, Passkey, API Keys, JWT, Audit.
 *   - Wave 2 (22 packages, Day 2 / +24h): Enterprise SAML/SCIM/Admin, React/Svelte/Vue/UI,
 *     Social OAuth Providers (Google, GitHub, Microsoft, Facebook), all 10 Framework
 *     Integrations, and Developer CLI.
 *   - Auto Mode (`--wave auto --max-packages 25`, default for npm): Inspects the live
 *     registry, skips any package whose version is already published, and publishes at
 *     most 25 remaining packages in a single 24-hour run.
 *
 * Usage (Staging Default):
 *   node scripts/publish-packages.mjs --dry-run
 *   node scripts/publish-packages.mjs --target npm --tag staging --wave wave-1 --confirm
 *   node scripts/publish-packages.mjs --target npm --tag staging --wave wave-2 --confirm
 *   node scripts/publish-packages.mjs --target npm --tag staging --staging-suffix 1 --wave auto --confirm
 *   node scripts/publish-packages.mjs --target npm --tag latest --wave auto --max-packages 25 --confirm
 *   node scripts/publish-packages.mjs --target github --wave all --confirm
 */
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { findAllWorkspacePackages, verifyWorkspaceReleaseReadiness } from './verify-release.mjs';

export const NPM_DAILY_PACKAGE_LIMIT = 25;
export const DEFAULT_NPM_PUBLISH_TAG = 'staging';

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
 * Resolves the effective package version for staging or prerelease runs.
 * - If stagingSuffix is empty, returns baseVersion (e.g., "0.1.0") published under `--tag staging`.
 * - If stagingSuffix is provided (e.g., "1" or "staging.1" or "rc.1"), returns e.g. "0.1.0-staging.1".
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
  let tag = (process.env.NPM_PUBLISH_TAG || DEFAULT_NPM_PUBLISH_TAG).trim() || DEFAULT_NPM_PUBLISH_TAG;
  let provenance = process.env.GITHUB_ACTIONS === 'true';
  let wave = 'auto'; // 'auto' | 'wave-1' | 'wave-2' | 'all'
  let maxPackages = NPM_DAILY_PACKAGE_LIMIT;
  let delayMs = 1500;
  let checkRegistry = true;
  let otp = (process.env.NPM_OTP || '').trim();
  let stagingSuffix = (process.env.NPM_STAGING_SUFFIX || '').trim();
  let customRegistry = (process.env.NPM_STAGING_REGISTRY || '').trim();

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--confirm') confirm = true;
    else if (arg === '--dry-run') confirm = false;
    else if (arg === '--staging') {
      tag = 'staging';
    } else if (arg === '--production' || arg === '--latest') {
      tag = 'latest';
    } else if (arg === '--no-provenance') provenance = false;
    else if (arg === '--provenance') provenance = true;
    else if (arg === '--no-check-registry') checkRegistry = false;
    else if (arg === '--check-registry') checkRegistry = true;
    else if (arg === '--target' && argv[i + 1]) {
      target = argv[i + 1];
      if (target === 'staging') {
        target = 'npm';
        tag = 'staging';
      }
      i += 1;
    } else if ((arg === '--tag' || arg === '--channel') && argv[i + 1]) {
      tag = argv[i + 1].trim();
      i += 1;
    } else if (arg === '--staging-suffix' && argv[i + 1]) {
      stagingSuffix = argv[i + 1].trim();
      if (!tag || tag === 'latest') {
        tag = 'staging';
      }
      i += 1;
    } else if (arg === '--registry' && argv[i + 1]) {
      customRegistry = argv[i + 1].trim();
      i += 1;
    } else if (arg === '--wave' && argv[i + 1]) {
      wave = argv[i + 1];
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
    tag,
    provenance,
    wave,
    maxPackages,
    delayMs,
    checkRegistry,
    otp,
    stagingSuffix,
    customRegistry,
  };
}

function sleepSync(ms) {
  if (ms <= 0) return;
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/**
 * Checks whether `pkgName@version` is already published on the target registry so that
 * re-runs or Wave 2 runs never waste the 25-package/24h npm quota on already-published packages.
 */
function isPackageVersionPublishedOnRegistry(pkgName, version, registryUrl) {
  const res = spawnSync(
    'npm',
    ['view', `${pkgName}@${version}`, 'version', '--registry', registryUrl],
    {
      stdio: 'pipe',
      encoding: 'utf8',
    }
  );
  if (res.status !== 0) return false;
  return (res.stdout || '').trim() === version;
}

function rewriteInternalDependencyVersions(depMap, effectiveVersion) {
  if (!depMap || typeof depMap !== 'object') return;
  for (const depName of Object.keys(depMap)) {
    if (depName === 'sea-auth' || depName.startsWith('@sea-auth/')) {
      depMap[depName] = `^${effectiveVersion}`;
    }
  }
}

function formatEotpRemediationMessage(pkgName) {
  return [
    `\n================================================================================`,
    `[sea-auth] npm EOTP Error while publishing "${pkgName}"`,
    `================================================================================`,
    `Why this happened:`,
    `  The NPM_TOKEN configured in GitHub Secrets is a "Publish" or Granular token`,
    `  that STILL requires interactive 2FA / browser OTP challenge ("EOTP").`,
    `  Non-interactive CI runners (GitHub Actions) cannot open a browser or enter 2FA.`,
    ``,
    `How to fix permanently for GitHub Actions (Recommended):`,
    `  1. Open https://www.npmjs.com -> Avatar -> Access Tokens -> Generate New Token`,
    `     - If using Classic Token: Select type "Automation" (Automation tokens bypass 2FA in CI).`,
    `     - If using Granular Access Token: Under Permissions -> Packages and scopes,`,
    `       set Read and Write AND check "Bypass two-factor authentication (2FA)".`,
    `     - Also check npm Profile -> Account Settings -> Two-Factor Authentication:`,
    `       make sure "Require two-factor authentication for write actions" does NOT block`,
    `       Automation tokens.`,
    `  2. Copy the new token (npm_...) and update the repository secret:`,
    `     https://github.com/sea-fr/sea-auth/settings/secrets/actions -> NPM_TOKEN`,
    ``,
    `Alternative (Manual run with 6-digit Authenticator OTP code):`,
    `  - In GitHub Actions -> Run workflow -> fill the optional "otp" input, OR`,
    `  - Run locally: node scripts/publish-packages.mjs --target npm --tag staging --wave auto --otp 123456 --confirm`,
    `================================================================================\n`,
  ].join('\n');
}

function publishSinglePackageToRegistry({
  pkgItem,
  registryUrl,
  registryLabel,
  dryRun,
  tag,
  provenance,
  checkRegistry,
  otp,
  stagingSuffix,
}) {
  const ghOwner = process.env.GITHUB_PACKAGES_SCOPE || 'sea-fr';
  const effectiveName =
    registryLabel === 'github' && !dryRun && ghOwner
      ? `@${ghOwner}/${
          pkgItem.name.startsWith('@sea-auth/')
            ? `sea-auth-${pkgItem.name.slice('@sea-auth/'.length)}`
            : 'sea-auth'
        }`
      : pkgItem.name;

  const effectiveVersion = resolveEffectivePackageVersion(pkgItem.version, stagingSuffix);

  if (!dryRun && checkRegistry) {
    if (isPackageVersionPublishedOnRegistry(effectiveName, effectiveVersion, registryUrl)) {
      return {
        status: 'SKIPPED_ALREADY_ON_REGISTRY',
        registry: registryLabel,
        version: effectiveVersion,
        tag,
        countedTowardQuota: false,
      };
    }
  }

  const args = ['publish', '--access', 'public', '--registry', registryUrl, '--tag', tag];
  if (dryRun) {
    args.push('--dry-run');
  } else {
    const isOfficialNpmRegistry = /^https:\/\/registry\.npmjs\.org\/?$/i.test(registryUrl);
    if (provenance && registryLabel.startsWith('npm') && isOfficialNpmRegistry) {
      args.push('--provenance');
    }
    if (otp && registryLabel.startsWith('npm')) {
      args.push('--otp', otp);
    }
  }

  const pkgJsonPath = path.join(pkgItem.dir, 'package.json');
  const originalContent = fs.readFileSync(pkgJsonPath, 'utf8');
  let modifiedPackageJson = false;

  try {
    if (registryLabel === 'github' || effectiveVersion !== pkgItem.version) {
      const parsed = JSON.parse(originalContent);
      if (registryLabel === 'github') {
        if (!dryRun && ghOwner) {
          parsed.name = effectiveName;
        }
        parsed.publishConfig = {
          access: 'public',
          registry: registryUrl,
        };
      }
      if (effectiveVersion !== pkgItem.version) {
        parsed.version = effectiveVersion;
        rewriteInternalDependencyVersions(parsed.dependencies, effectiveVersion);
        rewriteInternalDependencyVersions(parsed.peerDependencies, effectiveVersion);
        rewriteInternalDependencyVersions(parsed.optionalDependencies, effectiveVersion);
      }
      fs.writeFileSync(pkgJsonPath, `${JSON.stringify(parsed, null, 2)}\n`, 'utf8');
      modifiedPackageJson = true;
    }

    const res = spawnSync('npm', args, {
      cwd: pkgItem.dir,
      stdio: 'pipe',
      encoding: 'utf8',
    });

    const stderr = res.stderr || '';
    if (res.status !== 0) {
      if (/previously published versions|cannot publish over/i.test(stderr)) {
        return {
          status: 'SKIPPED_ALREADY_PUBLISHED',
          registry: registryLabel,
          version: effectiveVersion,
          tag,
          countedTowardQuota: false,
        };
      }
      if (/429|too many|rate limit/i.test(stderr)) {
        return {
          status: 'DEFERRED_NPM_24H_QUOTA_REACHED',
          registry: registryLabel,
          version: effectiveVersion,
          tag,
          countedTowardQuota: false,
          rateLimited: true,
        };
      }
      if (/code EOTP|one-time password|npmjs\.com\/auth\/cli/i.test(stderr)) {
        console.error(formatEotpRemediationMessage(pkgItem.name));
        throw new Error(
          `npm publish rejected with EOTP (2FA required) on ${pkgItem.name}. Replace NPM_TOKEN with an npm "Automation" token (or Granular token with "Bypass 2FA" enabled), or supply --otp <6-digit-code>.`
        );
      }
      throw new Error(
        `Failed to publish ${pkgItem.name}@${effectiveVersion} (tag=${tag}) to ${registryLabel} (exit ${res.status}):\n${stderr}`
      );
    }

    return {
      status: dryRun ? `DRY_RUN_OK (@${tag})` : `PUBLISHED (@${tag})`,
      registry: registryLabel,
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

if (import.meta.url === `file://${process.argv[1]}`) {
  const options = parseCliArgs(process.argv.slice(2));
  const audit = verifyWorkspaceReleaseReadiness();
  if (audit.issues.length > 0) {
    console.error('[sea-auth] Release readiness check failed before publish:', audit.issues);
    process.exit(1);
  }

  const allOrdered = getTopologicalPublishOrder();
  const waveFiltered = selectPackagesForWave(allOrdered, options.wave);
  const sampleVersion = resolveEffectivePackageVersion(
    waveFiltered[0]?.version || '0.1.0',
    options.stagingSuffix
  );

  console.log(
    `\nSea Auth Topological Package Publisher (${waveFiltered.length}/${allOrdered.length} packages in wave=${options.wave} · maxPerRun=${options.maxPackages} · target=${options.target} · tag=${options.tag} · version=${sampleVersion} · mode=${
      options.dryRun ? 'DRY-RUN' : 'LIVE PUBLISH'
    })\n`
  );

  const registries = [];
  if (options.target === 'npm' || options.target === 'both') {
    const npmRegistryUrl = options.customRegistry || 'https://registry.npmjs.org/';
    registries.push({
      label: options.tag === 'staging' ? 'npm (staging)' : `npm (${options.tag})`,
      url: npmRegistryUrl,
      enforceDailyCap: options.wave !== 'all',
    });
  }
  if (options.target === 'github' || options.target === 'both') {
    registries.push({
      label: 'github',
      url: 'https://npm.pkg.github.com/',
      enforceDailyCap: false,
    });
  }

  const results = [];
  for (const reg of registries) {
    let publishedInCurrentWindow = 0;
    let rateLimitedOnRegistry = false;

    for (const pkgItem of waveFiltered) {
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
        provenance: options.provenance,
        checkRegistry: options.checkRegistry,
        otp: options.otp,
        stagingSuffix: options.stagingSuffix,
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
        package: pkgItem.name,
        version: outcome.version,
        tag: outcome.tag,
        registry: reg.label,
        status: outcome.status,
      });
    }
  }

  console.table(results);
  console.log(
    `\nCompleted topological publish (${options.dryRun ? 'dry-run verification' : 'live release'} · wave=${options.wave} · tag=${options.tag}).\n`
  );
}
