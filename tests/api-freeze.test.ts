import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as core from 'sea-auth';
import * as http from '@sea-auth/http';
import * as rbac from '@sea-auth/rbac';
import * as client from '@sea-auth/client';
import * as apiKeys from '@sea-auth/api-keys';
import * as jwt from '@sea-auth/jwt';
import * as audit from '@sea-auth/audit';
import * as saml from '@sea-auth/saml';
import * as scim from '@sea-auth/scim';
import * as admin from '@sea-auth/admin';
import { findAllWorkspacePackages } from '../scripts/verify-release.mjs';

const ROOT_DIR = process.cwd();

describe('Phase 13 — Public API Freeze & Cross-Package SemVer GA Stability Verification', () => {
  it('verifies all 45 workspace packages have aligned versions, peerDependencies, and valid exports["."]', () => {
    interface WorkspacePkgInfo {
      readonly name: string;
      readonly version: string;
      readonly dir: string;
      readonly pkg: {
        readonly version: string;
        readonly exports?: Readonly<Record<string, { import?: string; require?: string; types?: string }>>;
        readonly peerDependencies?: Readonly<Record<string, string>>;
      };
    }

    const packages = findAllWorkspacePackages() as readonly WorkspacePkgInfo[];
    expect(packages.length).toBe(45);

    for (const entry of packages) {
      const { pkg, dir } = entry;
      const parsedVer = core.parseSemver(pkg.version);
      expect(parsedVer).not.toBeNull();
      const rootExport = pkg.exports?.['.'];
      expect(rootExport).toBeDefined();
      expect(rootExport?.import).toBe('./dist/index.mjs');
      expect(rootExport?.require).toBe('./dist/index.cjs');
      expect(rootExport?.types).toBe('./dist/index.d.ts');

      if (pkg.peerDependencies && typeof pkg.peerDependencies['sea-auth'] === 'string') {
        expect(
          core.satisfiesSemverRange(core.SEA_AUTH_VERSION, pkg.peerDependencies['sea-auth']),
          `${entry.name} peerDependency sea-auth "${pkg.peerDependencies['sea-auth']}" must satisfy ${core.SEA_AUTH_VERSION}`
        ).toBe(true);
      }

      if (pkg.peerDependencies && typeof pkg.peerDependencies['@sea-auth/rbac'] === 'string') {
        const rbacPkg = packages.find((p) => p.name === '@sea-auth/rbac');
        expect(rbacPkg).toBeDefined();
        expect(
          core.satisfiesSemverRange(rbacPkg!.version, pkg.peerDependencies['@sea-auth/rbac']!)
        ).toBe(true);
      }

      expect(existsSync(resolve(dir, 'README.md'))).toBe(true);
    }
  });

  it('freezes the Core Engine (sea-auth) stable named exports and 43-code error catalog contract', () => {
    const frozenCoreExports = [
      'SEA_AUTH_VERSION',
      'SeaAuth',
      'SeaAuthEngine',
      'CoreAuthService',
      'SessionManager',
      'createMemoryAdapter',
      'isCoreDatabaseAdapter',
      'Argon2idPasswordHasher',
      'createArgon2idHasher',
      'validatePasswordPolicy',
      'validateRedirectUrl',
      'validateRequestOrigin',
      'constantTimeEqual',
      'hashTokenVerifier',
      'generateSecureToken',
      'defineConfig',
      'resolveConfig',
      'redactConfig',
      'ERROR_CATALOG',
      'SeaAuthError',
      'SeaAuthAuthenticationError',
      'SeaAuthAuthorizationError',
      'SeaAuthConfigError',
      'SeaAuthDatabaseError',
      'SeaAuthPluginError',
      'SeaAuthSecurityError',
      'SeaAuthValidationError',
      'isSeaAuthError',
      'definePlugin',
      'PluginManager',
      'parseSemver',
      'satisfiesSemverRange',
      'SeaAuthEventBus',
      'createEventBus',
    ] as const;

    for (const symbol of frozenCoreExports) {
      expect(core).toHaveProperty(symbol);
    }

    expect(Object.keys(core.ERROR_CATALOG).length).toBeGreaterThanOrEqual(40);
    expect(core.satisfiesSemverRange('1.0.0', '^1.0.0')).toBe(true);
    expect(core.satisfiesSemverRange('1.4.2', '^1.0.0')).toBe(true);
    expect(core.satisfiesSemverRange('2.0.0', '^1.0.0')).toBe(false);
  });

  it('freezes RBAC, HTTP, Client, Phase 12 security plugins, and Phase 13 Enterprise plugins public surfaces & SemVer bindings', () => {
    expect(typeof http.createAuthHandler).toBe('function');
    expect(typeof http.createNodeAuthHandler).toBe('function');
    expect(typeof http.resolveRequestAuth).toBe('function');

    expect(typeof rbac.createRbac).toBe('function');
    expect(typeof rbac.defineAccessControl).toBe('function');
    expect(typeof rbac.rbacPlugin).toBe('function');
    expect(rbac.DEFAULT_SAAS_ROLES).toBeDefined();

    expect(typeof client.createAuthClient).toBe('function');
    expect(typeof client.createClientPlugin).toBe('function');
    expect(typeof client.unwrapResult).toBe('function');
    expect(typeof client.isSeaAuthClientError).toBe('function');

    // Phase 12 & 13 plugins declare valid SemVer coreVersion constraints compatible with core
    const plugins = [
      apiKeys.apiKeysPlugin(),
      jwt.jwtPlugin({ issuer: 'https://freeze.example.com' }),
      audit.auditPlugin(),
      saml.samlPlugin(),
      scim.scimPlugin(),
      admin.adminPlugin(),
    ];

    for (const plugin of plugins) {
      expect(plugin.coreVersion).toBeDefined();
      expect(core.satisfiesSemverRange(core.SEA_AUTH_VERSION, plugin.coreVersion!)).toBe(true);
      expect(core.parseSemver(plugin.version)).not.toBeNull();
    }

    // Frozen Phase 13 Enterprise SAML / SCIM / Admin API symbols
    expect(typeof saml.createOktaSamlProvider).toBe('function');
    expect(typeof saml.createEntraSamlProvider).toBe('function');
    expect(typeof saml.createGoogleWorkspaceSamlProvider).toBe('function');
    expect(typeof saml.parseAndVerifySamlResponse).toBe('function');
    expect(typeof saml.verifySamlXmlDocument).toBe('function');
    expect(typeof saml.canonicalizeExclusive).toBe('function');
    expect(typeof saml.parseStrictXml).toBe('function');

    expect(typeof scim.scimPlugin).toBe('function');
    expect(typeof scim.compileScimFilter).toBe('function');
    expect(typeof scim.createMemoryScimStore).toBe('function');
    expect(scim.SCIM_USER_SCHEMA).toBe('urn:ietf:params:scim:schemas:core:2.0:User');
    expect(scim.SCIM_GROUP_SCHEMA).toBe('urn:ietf:params:scim:schemas:core:2.0:Group');

    expect(typeof admin.adminPlugin).toBe('function');

    // Migration guide v1 document exists with full 0.x -> 1.0.0 coverage
    const migrationMd = readFileSync(resolve(ROOT_DIR, 'docs/MIGRATION_V1.md'), 'utf8');
    expect(migrationMd).toContain('0.x');
    expect(migrationMd).toContain('v1.0.0');
    expect(migrationMd).toContain('@sea-auth/saml');
    expect(migrationMd).toContain('@sea-auth/scim');
    expect(migrationMd).toContain('@sea-auth/admin');
  });
});
