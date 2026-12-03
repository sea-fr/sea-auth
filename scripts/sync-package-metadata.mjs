#!/usr/bin/env node
/**
 * Synchronizes open-source repository, homepage, issue tracker, and npm publishConfig
 * metadata across all 45 workspace packages for https://github.com/sea-fr/sea-auth.
 */
import fs from 'node:fs';
import path from 'node:path';
import { findAllWorkspacePackages } from './verify-release.mjs';

const PUBLIC_REPO_HTTPS = 'https://github.com/sea-fr/sea-auth';
const PUBLIC_REPO_GIT = 'git+https://github.com/sea-fr/sea-auth.git';

export function syncAllWorkspacePackageMetadata() {
  const packages = findAllWorkspacePackages();
  let updatedCount = 0;

  for (const item of packages) {
    const pkgPath = path.join(item.dir, 'package.json');
    const relDir = item.relativeDir.replace(/\\/g, '/');
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));

    pkg.repository = {
      type: 'git',
      url: PUBLIC_REPO_GIT,
      directory: relDir,
    };
    pkg.homepage = `${PUBLIC_REPO_HTTPS}/tree/main/${relDir}#readme`;
    pkg.bugs = {
      url: `${PUBLIC_REPO_HTTPS}/issues`,
    };
    pkg.publishConfig = {
      access: 'public',
      registry: 'https://registry.npmjs.org/',
    };

    fs.writeFileSync(pkgPath, `${JSON.stringify(pkg, null, 2)}\n`, 'utf8');
    updatedCount += 1;
  }

  return { updatedCount, publicRepoUrl: PUBLIC_REPO_HTTPS };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const res = syncAllWorkspacePackageMetadata();
  console.log(
    `[sea-auth] Synchronized repository & publishConfig metadata for ${res.updatedCount} packages -> ${res.publicRepoUrl}`
  );
}
