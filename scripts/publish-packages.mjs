#!/usr/bin/env node
/**
 * Topological Multi-Registry Package Publisher for Sea Auth (45 Workspace Packages)
 *
 * Publishes Sea Auth packages in strict topological dependency order from the
 * public open-source repository (https://github.com/sea-fr/sea-auth) to:
 *   1. npm Public Registry (https://registry.npmjs.org/) with Sigstore provenance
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
 * Usage:
 *   node scripts/publish-packages.mjs --dry-run
 *   node scripts/publish-packages.mjs --target npm --wave wave-1 --confirm
 *   node scripts/publish-packages.mjs --target npm --wave wave-2 --confirm
 *   node scripts/publish-packages.mjs --target npm --wave auto --max-packages 25 --confirm
 *   node scripts/publish-packages.mjs --target github --wave all --confirm
 */
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { findAllWorkspacePackages, verifyWorkspaceReleaseReadiness } from './verify-release.mjs';

export const NPM_DAILY_PACKAGE_LIMIT = 25;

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

function parseCliArgs(argv) {
  let target = 'npm'; // 'npm' | 'github' | 'both'
  let confirm = false;
  let tag = 'latest';
  let provenance = process.env.GITHUB_ACTIONS === 'true';
  let wave = 'auto'; // 'auto' | 'wave-1' | 'wave-2' | 'all'
  let maxPackages = NPM_DAILY_PACKAGE_LIMIT;
  let delayMs = 1500;
  let checkRegistry = true;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--confirm') confirm = true;
    else if (arg === '--dry-run') confirm = false;
    else if (arg === '--no-provenance') provenance = false;
    else if (arg === '--provenance') provenance = true;
    else if (arg === '--no-check-registry') checkRegistry = false;
    else if (arg === '--check-registry') checkRegistry = true;
    else if (arg === '--target' && argv[i + 1]) {
      target = argv[i + 1];
      i += 1;
    } else if (arg === '--tag' && argv[i + 1]) {
      tag = argv[i + 1];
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
    }
  }

  const dryRun = !confirm;
  return { target, dryRun, tag, provenance, wave, maxPackages, delayMs, checkRegistry };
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

function publishSinglePackageToRegistry({
  pkgItem,
  registryUrl,
  registryLabel,
  dryRun,
  tag,
  provenance,
  checkRegistry,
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

  if (!dryRun && checkRegistry) {
    if (isPackageVersionPublishedOnRegistry(effectiveName, pkgItem.version, registryUrl)) {
      return {
        status: 'SKIPPED_ALREADY_ON_REGISTRY',
        registry: registryLabel,
        countedTowardQuota: false,
      };
    }
  }

  const args = ['publish', '--access', 'public', '--registry', registryUrl, '--tag', tag];
  if (dryRun) {
    args.push('--dry-run');
  } else if (provenance && registryLabel === 'npm') {
    args.push('--provenance');
  }

  const pkgJsonPath = path.join(pkgItem.dir, 'package.json');
  const originalContent = fs.readFileSync(pkgJsonPath, 'utf8');

  try {
    if (registryLabel === 'github') {
      const parsed = JSON.parse(originalContent);
      if (!dryRun && ghOwner) {
        parsed.name = effectiveName;
      }
      parsed.publishConfig = {
        access: 'public',
        registry: registryUrl,
      };
      fs.writeFileSync(pkgJsonPath, `${JSON.stringify(parsed, null, 2)}\n`, 'utf8');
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
          countedTowardQuota: false,
        };
      }
      if (/429|too many|rate limit/i.test(stderr)) {
        return {
          status: 'DEFERRED_NPM_24H_QUOTA_REACHED',
          registry: registryLabel,
          countedTowardQuota: false,
          rateLimited: true,
        };
      }
      throw new Error(
        `Failed to publish ${pkgItem.name} to ${registryLabel} (exit ${res.status}):\n${stderr}`
      );
    }

    return {
      status: dryRun ? 'DRY_RUN_OK' : 'PUBLISHED',
      registry: registryLabel,
      countedTowardQuota: true,
    };
  } finally {
    if (registryLabel === 'github') {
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

  console.log(
    `\nSea Auth Topological Package Publisher (${waveFiltered.length}/${allOrdered.length} packages in wave=${options.wave} · maxPerRun=${options.maxPackages} · target=${options.target} · mode=${
      options.dryRun ? 'DRY-RUN' : 'LIVE PUBLISH'
    })\n`
  );

  const registries = [];
  if (options.target === 'npm' || options.target === 'both') {
    registries.push({
      label: 'npm',
      url: 'https://registry.npmjs.org/',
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
      if (
        rateLimitedOnRegistry ||
        (reg.enforceDailyCap && publishedInCurrentWindow >= options.maxPackages)
      ) {
        results.push({
          wave: `Wave ${pkgItem.wave}`,
          tier: `Tier ${pkgItem.tier}`,
          package: pkgItem.name,
          version: pkgItem.version,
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
        version: pkgItem.version,
        registry: reg.label,
        status: outcome.status,
      });
    }
  }

  console.table(results);
  console.log(
    `\nCompleted topological publish (${options.dryRun ? 'dry-run verification' : 'live release'} · wave=${options.wave}).\n`
  );
}

