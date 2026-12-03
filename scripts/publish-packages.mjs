#!/usr/bin/env node
/**
 * Topological Multi-Registry Package Publisher for Sea Auth (45 Workspace Packages)
 *
 * Publishes all 45 Sea Auth packages in strict topological dependency order from the
 * public open-source repository (https://github.com/sea-fr/sea-auth) to:
 *   1. npm Public Registry (https://registry.npmjs.org/) with Sigstore provenance
 *   2. GitHub Packages Registry (https://npm.pkg.github.com/)
 *
 * Usage:
 *   node scripts/publish-packages.mjs --dry-run
 *   node scripts/publish-packages.mjs --target npm --confirm
 *   node scripts/publish-packages.mjs --target github --confirm
 *   node scripts/publish-packages.mjs --target both --confirm
 */
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { findAllWorkspacePackages, verifyWorkspaceReleaseReadiness } from './verify-release.mjs';

/**
 * 4-Tier topological dependency order ensuring every upstream dependency is published
 * and resolvable before any downstream dependent package is published.
 */
export const TOPOLOGICAL_PUBLISH_TIERS = [
  {
    tier: 1,
    label: 'Core Engine',
    packages: ['sea-auth'],
  },
  {
    tier: 2,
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
    label: 'Native Database Drivers, ORM Integrations & Core Auth Plugins',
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
      '@sea-auth/saml',
      '@sea-auth/scim',
      '@sea-auth/admin',
      '@sea-auth/react',
      '@sea-auth/svelte',
      '@sea-auth/vue',
    ],
  },
  {
    tier: 4,
    label: 'OAuth Providers, Framework Integrations, UI Kits & Developer CLI',
    packages: [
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
        tierLabel: group.label,
        ...found,
      });
      byName.delete(pkgName);
    }
  }

  for (const leftover of byName.values()) {
    ordered.push({
      tier: 5,
      tierLabel: 'Additional Workspace Packages',
      ...leftover,
    });
  }

  return ordered;
}

function parseCliArgs(argv) {
  let target = 'npm'; // 'npm' | 'github' | 'both'
  let confirm = false;
  let tag = 'latest';
  let provenance = process.env.GITHUB_ACTIONS === 'true';

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--confirm') confirm = true;
    else if (arg === '--dry-run') confirm = false;
    else if (arg === '--no-provenance') provenance = false;
    else if (arg === '--provenance') provenance = true;
    else if (arg === '--target' && argv[i + 1]) {
      target = argv[i + 1];
      i += 1;
    } else if (arg === '--tag' && argv[i + 1]) {
      tag = argv[i + 1];
      i += 1;
    }
  }

  const dryRun = !confirm;
  return { target, dryRun, tag, provenance };
}

function publishSinglePackageToRegistry({ pkgItem, registryUrl, registryLabel, dryRun, tag, provenance }) {
  const args = ['publish', '--access', 'public', '--registry', registryUrl, '--tag', tag];
  if (dryRun) {
    args.push('--dry-run');
  } else if (provenance && registryLabel === 'npm') {
    args.push('--provenance');
  }

  // When publishing to GitHub Packages (https://npm.pkg.github.com/) under the sea-fr org,
  // unscoped "sea-auth" or "@sea-auth/*" packages can optionally be aliased or published directly
  // if the org scope matches. For GitHub Packages, ensure temporary publishConfig.registry is set.
  const pkgJsonPath = path.join(pkgItem.dir, 'package.json');
  const originalContent = fs.readFileSync(pkgJsonPath, 'utf8');

  try {
    if (registryLabel === 'github') {
      const parsed = JSON.parse(originalContent);
      // GitHub Packages requires scoped package names matching the owner (@sea-fr/*)
      // unless publishing under @sea-auth org. Map unscoped 'sea-auth' or '@sea-auth/*'
      // to '@sea-fr/*' when GITHUB_PACKAGES_OWNER=sea-fr is active during live GitHub Packages publish.
      const ghOwner = process.env.GITHUB_PACKAGES_SCOPE || 'sea-fr';
      if (!dryRun && ghOwner) {
        const shortName = parsed.name.startsWith('@sea-auth/')
          ? parsed.name.slice('@sea-auth/'.length)
          : parsed.name;
        parsed.name = `@${ghOwner}/${shortName === 'sea-auth' ? 'sea-auth' : `sea-auth-${shortName}`}`;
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
        return { status: 'SKIPPED_ALREADY_PUBLISHED', registry: registryLabel };
      }
      throw new Error(
        `Failed to publish ${pkgItem.name} to ${registryLabel} (exit ${res.status}):\n${stderr}`
      );
    }

    return {
      status: dryRun ? 'DRY_RUN_OK' : 'PUBLISHED',
      registry: registryLabel,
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

  const ordered = getTopologicalPublishOrder();
  console.log(
    `\nSea Auth Topological Package Publisher (${ordered.length} packages · target=${options.target} · mode=${
      options.dryRun ? 'DRY-RUN' : 'LIVE PUBLISH'
    })\n`
  );

  const registries = [];
  if (options.target === 'npm' || options.target === 'both') {
    registries.push({ label: 'npm', url: 'https://registry.npmjs.org/' });
  }
  if (options.target === 'github' || options.target === 'both') {
    registries.push({ label: 'github', url: 'https://npm.pkg.github.com/' });
  }

  const results = [];
  for (const pkgItem of ordered) {
    for (const reg of registries) {
      const outcome = publishSinglePackageToRegistry({
        pkgItem,
        registryUrl: reg.url,
        registryLabel: reg.label,
        dryRun: options.dryRun,
        tag: options.tag,
        provenance: options.provenance,
      });
      results.push({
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
    `\nCompleted topological publish (${options.dryRun ? 'dry-run verification' : 'live release'}) for ${ordered.length} packages.\n`
  );
}
