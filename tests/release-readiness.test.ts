import { existsSync, readFileSync, rmSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { stagePublicRepository } from '../scripts/prepare-public-repo.mjs';
import { getTopologicalPublishOrder, TOPOLOGICAL_PUBLISH_TIERS } from '../scripts/publish-packages.mjs';
import { verifyWorkspaceReleaseReadiness } from '../scripts/verify-release.mjs';

describe('Phase 8 — Open Source Release, Dual-Repo Sync & Multi-Registry Publish Readiness', () => {
  it('verifies all 32 workspace packages have valid metadata, https://github.com/sea-fr/sea-auth repository, and built ESM, CJS, and .d.ts artifacts', () => {
    const report = verifyWorkspaceReleaseReadiness();
    expect(report.packageCount).toBe(32);
    expect(report.issues).toEqual([]);
    expect(report.readyCount).toBe(32);

    for (const item of report.summary) {
      expect(item.version).toBe('0.1.0');
      expect(item.license).toBe('MIT');
      expect(item.repository).toBe(true);
      expect(item.esm).toBe(true);
      expect(item.cjs).toBe(true);
      expect(item.dts).toBe(true);
      expect(item.status).toBe('READY');
    }
  });

  it('verifies topological publish order covers all 32 packages across 4 dependency tiers', () => {
    const ordered = getTopologicalPublishOrder();
    expect(ordered.length).toBe(32);
    expect(TOPOLOGICAL_PUBLISH_TIERS.length).toBe(4);
    expect(ordered[0]?.name).toBe('sea-auth');
    expect(ordered[0]?.tier).toBe(1);
  });

  it('verifies public repo staging (budhijokos -> sea-fr/sea-auth) includes packages & docs while excluding private website src/', () => {
    const stageDir = resolve(process.cwd(), '.public-repo-stage-test');
    try {
      const staged = stagePublicRepository(stageDir);
      expect(staged.stagedPackageCount).toBe(32);
      expect(staged.excludedPrivateWebsite).toBe(true);
      expect(existsSync(resolve(stageDir, 'src'))).toBe(false);
      expect(existsSync(resolve(stageDir, 'index.html'))).toBe(false);
      expect(existsSync(resolve(stageDir, 'packages/core/package.json'))).toBe(true);
      expect(existsSync(resolve(stageDir, 'docs/GITHUB_SYNC_AND_NPM_PUBLISH_PLAN.md'))).toBe(true);
      expect(existsSync(resolve(stageDir, 'llm.txt'))).toBe(true);
      expect(existsSync(resolve(stageDir, 'llm-full.txt'))).toBe(true);
      expect(existsSync(resolve(stageDir, 'tests/shared-dal-contract.ts'))).toBe(true);
      expect(existsSync(resolve(stageDir, 'tests/database-contract.test.ts'))).toBe(true);
      expect(existsSync(resolve(stageDir, '.github/workflows/ci.yml'))).toBe(true);
      expect(existsSync(resolve(stageDir, '.github/workflows/publish-packages.yml'))).toBe(true);
    } finally {
      if (existsSync(stageDir)) {
        rmSync(stageDir, { recursive: true, force: true });
      }
    }
  });

  it('verifies .env.example contains no live secrets and OSS governance & sync workflow files exist', () => {
    const envExample = readFileSync(resolve(process.cwd(), '.env.example'), 'utf8');
    expect(envExample).not.toMatch(/sk_live_|ghp_[a-zA-Z0-9]{20,}|AIza[0-9A-Za-z-_]{35}/);

    const license = readFileSync(resolve(process.cwd(), 'LICENSE'), 'utf8');
    expect(license).toContain('MIT License');
    expect(license).toContain('https://github.com/sea-fr/sea-auth');

    const codeOfConduct = readFileSync(resolve(process.cwd(), 'CODE_OF_CONDUCT.md'), 'utf8');
    expect(codeOfConduct).toContain('Contributor Covenant Code of Conduct');

    const securityMd = readFileSync(resolve(process.cwd(), 'SECURITY.md'), 'utf8');
    expect(securityMd).toContain('Security Policy');

    const contributingMd = readFileSync(resolve(process.cwd(), 'CONTRIBUTING.md'), 'utf8');
    expect(contributingMd).toContain('Contributing to Sea Auth');

    const changelogMd = readFileSync(resolve(process.cwd(), 'CHANGELOG.md'), 'utf8');
    expect(changelogMd).toContain('0.1.0');

    const syncWorkflow = readFileSync(
      resolve(process.cwd(), '.github/workflows/sync-public-repo.yml'),
      'utf8'
    );
    expect(syncWorkflow).toContain('https://x-access-token:${PUBLIC_REPO_SYNC_TOKEN}@github.com/sea-fr/sea-auth.git');
  });
});
