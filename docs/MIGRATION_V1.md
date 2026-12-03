# Sea Auth — `0.x` to `v1.0.0` GA Migration & Public API Freeze Guide

This guide documents the **Public API Freeze contract**, **SemVer stability guarantees**, and step-by-step migration checklist from `0.1.x` (`Phases 1–13`) to `Sea Auth v1.0.0` General Availability across all **45 workspace packages**.

---

## 1. SemVer Stability Guarantee (`v1.0.0` Contract)

Upon `v1.0.0`, all **45 workspace packages** follow strict [Semantic Versioning 2.0.0](https://semver.org/):

| Scope | Guarantee |
| :--- | :--- |
| **Major (`1.x.0 -> 2.0.0`)** | Breaking changes to frozen exported symbols, database column contracts, HTTP wire schemas, or plugin hook signatures. |
| **Minor (`1.0.0 -> 1.1.0`)** | Backward-compatible new plugins, new framework/DB adapters, optional config fields, and additive event payloads. |
| **Patch (`1.0.0 -> 1.0.1`)** | Security patches, bug fixes, dependency bumps, and performance improvements with zero breaking API changes. |
| **Plugin Compatibility Window** | First-party plugins declare `coreVersion` SemVer ranges (`^0.1.0` in `0.x`, `^1.0.0` in `1.x`), enforced deterministically by `PluginManager` at boot. |
| **Experimental Symbols** | Any future experimental helpers must be explicitly prefixed `unstable_` before graduation to frozen exports. |

Verified automatically by `tests/api-freeze.test.ts` and `scripts/verify-release.mjs`.

---

## 2. Frozen Public API Surface Summary

### Core Engine (`sea-auth`)
- Engine lifecycle: `SeaAuth`, `SeaAuthEngine` (`init`, `destroy`, `handle` / `getExtension`, `getDiagnostics`).
- Auth flows: `signUp`, `signIn`, `signOut`, `getSession`, `getUser`, `updateAccount`, `deleteAccount`, `changePassword`, `requestEmailVerification`, `verifyEmail`, `requestPasswordReset`, `resetPassword`, `refreshSession`, `listSessions`, `revokeSession`, `revokeAllSessions`.
- Security & config: `defineConfig`, `resolveConfig`, `redactConfig`, `Argon2idPasswordHasher`, `OWASP_ARGON2ID_DEFAULTS`, `OWASP_ARGON2ID_MINIMUMS`, `validateRequestOrigin`, `validateRedirectUrl`, `constantTimeEqual`, `hashTokenVerifier`, `generateSecureToken`.
- Errors & Events: `ERROR_CATALOG`, `SeaAuthError`, typed subclasses (`SeaAuthSecurityError`, `SeaAuthAuthenticationError`, `SeaAuthAuthorizationError`, `SeaAuthValidationError`, `SeaAuthConfigError`, `SeaAuthDatabaseError`, `SeaAuthPluginError`), `isSeaAuthError`, `SeaAuthEventBus`.
- Plugin SDK: `definePlugin`, `PluginManager`, `parseSemver`, `satisfiesSemverRange`.

### Enterprise B2B SSO, Provisioning & Admin (Phase 13)
- **`@sea-auth/saml`**: `samlPlugin`, `createOktaSamlProvider`, `createEntraSamlProvider`, `createGoogleWorkspaceSamlProvider`, `parseAndVerifySamlResponse`, `verifySamlXmlDocument`, `canonicalizeExclusive`, `parseStrictXml`, `signSamlAssertionInResponseXml`, `createMemorySamlRequestStore`, `createMemorySamlReplayStore`.
- **`@sea-auth/scim`**: `scimPlugin`, `ScimProtocolError`, `compileScimFilter`, `createMemoryScimStore`, RFC 7643/7644 schema URIs (`SCIM_USER_SCHEMA`, `SCIM_GROUP_SCHEMA`, etc.).
- **`@sea-auth/admin`**: `adminPlugin`, role rank hierarchy enforcement, `banUser`, `unbanUser`, `setUserRole`, `revokeUserSessions`, `deleteUser`, `startImpersonation`, `stopImpersonation`, `inspectImpersonation`.

### DAL, ORMs, Framework Adapters & UI
- **DAL & Drivers (`11` packages)**: `@sea-auth/adapters` (`CORE_TABLES`, `SqlMigrationRunner`), `@sea-auth/sqlite`, `@sea-auth/postgres`, `@sea-auth/mysql`, `@sea-auth/mongodb`, `@sea-auth/redis`, `@sea-auth/d1`, `@sea-auth/libsql`, `@sea-auth/upstash`, `@sea-auth/drizzle`, `@sea-auth/prisma`.
- **Framework Bridges (`11` packages)**: `@sea-auth/http` (`createAuthHandler`, `createNodeAuthHandler`), `@sea-auth/seakit`, `@sea-auth/sveltekit`, `@sea-auth/nextjs`, `@sea-auth/nuxt`, `@sea-auth/hono`, `@sea-auth/elysia`, `@sea-auth/express`, `@sea-auth/fastify`, `@sea-auth/forge-fr`, `@sea-auth/zee`.
- **Authorization, Client, UI & CLI (`7` packages)**: `@sea-auth/rbac`, `@sea-auth/client`, `@sea-auth/react`, `@sea-auth/svelte`, `@sea-auth/vue`, `@sea-auth/ui`, `@sea-auth/cli`.

---

## 3. Step-by-Step Upgrade Checklist (`0.x -> 1.0.0`)

### Step 1: Verify `secret` Entropy and Cookie Defaults
- Confirm `SEA_AUTH_SECRET` is at least **32 characters** (`MIN_SECRET_LENGTH = 32`).
- Confirm `trustedOrigins` lists explicit origins (`https://...`); `Origin: null` and wildcard origins remain blocked by default.

### Step 2: Check Database Adapter Accounts Repository (OAuth / Passkeys / SAML)
- If upgrading from early `0.1.0` prototypes that implemented custom `CoreDatabaseAdapter` objects without `accounts`, ensure `adapter.accounts` is implemented (`findByProviderAccount`, `create`, `listByUserId`, `deleteByUserId`).
- All official adapters (`@sea-auth/{sqlite,postgres,mysql,mongodb,d1,libsql,drizzle,prisma}`) already implement `accounts` and include migration tables via `SqlMigrationRunner`, `generateDrizzleSchema`, and `generatePrismaSchema`.

### Step 3: Upgrade `argon2id` Memory Floor & Session Hashing
- Do **not** disable `session.hashVerifier: true` (default) in production; session tokens are stored solely as SHA-256 hashes.
- Use `OWASP_ARGON2ID_DEFAULTS` (`m=19456 KiB, t=2, p=1` or higher). Existing users logging in with lower historical parameters are automatically rehashed via transparent `needsRehash` upgrades.

### Step 4: Adopting Phase 13 Enterprise Plugins Safely
1. **SAML 2.0 (`@sea-auth/saml`)**:
   - Keep `wantAssertionsSigned: true` (default) and `allowIdpInitiated: false` (default) for SP-initiated CSRF-bound SSO.
   - Always pin X.509 certificates per tenant/provider in `idpCertificates`.
   - Use shared/persistent `requestStore` and `replayStore` implementations (e.g., backed by `@sea-auth/redis` or `@sea-auth/upstash`) in multi-instance production clusters so `InResponseTo` nonces and assertion IDs cannot replay across workers.
2. **SCIM 2.0 (`@sea-auth/scim`)**:
   - Always register `rbacPlugin()` before or alongside `scimPlugin()`.
   - Issue a dedicated `createTenantToken({ organizationId, name })` per customer organization — never share provisioning tokens across tenants.
   - Use a persistent `ScimStore` in multi-instance clusters.
3. **Admin & Impersonation (`@sea-auth/admin`)**:
   - Pair with `@sea-auth/audit` subscribing to `admin:*` events (`admin:impersonation_started`, `admin:impersonation_stopped`, `admin:user_banned`, `admin:user_role_updated`, `admin:user_deleted`).
   - Impersonation sessions automatically enforce non-extendable `absoluteExpiresAt` and block chained impersonation.

### Step 5: Lock Workspace Dependencies Before `1.0.0` Cutover
1. Run full verification gates:
   ```bash
   npm run build:packages
   npm run lint
   npm run test
   npm run release:check
   ```
2. Update package ranges cleanly from `^0.1.0` to `^1.0.0` when publishing the `1.0.0` release tag via `.github/workflows/publish-packages.yml`.
