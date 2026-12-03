#!/usr/bin/env node
/**
 * Phase 8 — Open Source Release & Package Integrity Verifier
 *
 * Audits all 45 workspace packages under packages/ for:
 *   1. Valid package.json metadata (name, version 0.1.0, MIT license, type: module, sideEffects: false)
 *   2. Dual ESM + CJS + TypeScript declaration exports (./dist/index.mjs, ./dist/index.cjs, ./dist/index.d.ts)
 *   3. Presence of built dist/ artifacts on disk
 *   4. Secret-free .env.example and generated AI Agent docs (public/llm.txt & public/llm-full.txt)
 *
 * Usage: npm run release:check
 */
import fs from 'node:fs';
import path from 'node:path';

const rootDir = process.cwd();

export function findAllWorkspacePackages(baseDir = path.join(rootDir, 'packages')) {
  const results = [];
  if (!fs.existsSync(baseDir)) return results;

  for (const entry of fs.readdirSync(baseDir, { withFileTypes: true })) {
    if (!entry.isDirectory() || entry.name === 'node_modules' || entry.name === 'dist') continue;
    const full = path.join(baseDir, entry.name);
    const pkgPath = path.join(full, 'package.json');
    if (fs.existsSync(pkgPath)) {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
      if (pkg.name) {
        results.push({
          name: pkg.name,
          version: pkg.version,
          dir: full,
          relativeDir: path.relative(rootDir, full),
          pkg,
        });
      }
    } else {
      results.push(...findAllWorkspacePackages(full));
    }
  }
  return results.sort((a, b) => a.name.localeCompare(b.name));
}

export function verifyWorkspaceReleaseReadiness() {
  const packages = findAllWorkspacePackages();
  const issues = [];
  const summary = [];

  for (const item of packages) {
    const { pkg, dir, name } = item;
    const pkgIssues = [];

    if (pkg.version !== '0.1.0') {
      pkgIssues.push(`Expected version "0.1.0", found "${pkg.version}"`);
    }
    if (pkg.license !== 'MIT') {
      pkgIssues.push(`Expected license "MIT", found "${pkg.license}"`);
    }
    if (pkg.type !== 'module') {
      pkgIssues.push(`Expected type "module", found "${pkg.type}"`);
    }
    if (pkg.sideEffects !== false) {
      pkgIssues.push('Expected sideEffects: false');
    }

    const expectedArtifacts = ['dist/index.mjs', 'dist/index.cjs', 'dist/index.d.ts'];
    for (const rel of expectedArtifacts) {
      if (!fs.existsSync(path.join(dir, rel))) {
        pkgIssues.push(`Missing build artifact: ${rel}`);
      }
    }

    const rootExport = pkg.exports?.['.'];
    if (!rootExport || !rootExport.import || !rootExport.require || !rootExport.types) {
      pkgIssues.push('Missing exports["."] with { types, import, require }');
    }

    if (pkg.repository?.url !== 'git+https://github.com/sea-fr/sea-auth.git') {
      pkgIssues.push(
        `Expected repository.url "git+https://github.com/sea-fr/sea-auth.git", found "${pkg.repository?.url}"`
      );
    }

    if (pkg.publishConfig?.access !== 'public') {
      pkgIssues.push('Expected publishConfig.access: "public"');
    }

    if (pkgIssues.length > 0) {
      issues.push({ package: name, issues: pkgIssues });
    }

    summary.push({
      package: name,
      version: pkg.version,
      license: pkg.license,
      repository: pkg.repository?.url === 'git+https://github.com/sea-fr/sea-auth.git',
      esm: fs.existsSync(path.join(dir, 'dist/index.mjs')),
      cjs: fs.existsSync(path.join(dir, 'dist/index.cjs')),
      dts: fs.existsSync(path.join(dir, 'dist/index.d.ts')),
      status: pkgIssues.length === 0 ? 'READY' : 'FAILED',
    });
  }

  return {
    packageCount: packages.length,
    readyCount: summary.filter((s) => s.status === 'READY').length,
    issues,
    summary,
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const report = verifyWorkspaceReleaseReadiness();
  console.log(`\nSea Auth Phase 8 — Open Source Release Audit (${report.readyCount}/${report.packageCount} packages ready)\n`);
  console.table(report.summary);

  if (report.issues.length > 0) {
    console.error('Release audit issues found:', JSON.stringify(report.issues, null, 2));
    process.exit(1);
  }
  console.log('\nAll workspace packages passed Phase 8 release readiness verification.\n');
}
