# Changelog

All notable changes to the Sea Auth monorepo are documented in this file.
This project adheres to [Semantic Versioning](https://semver.org/).

## [0.1.0] — 2026-12-02

### Added

- **Phase 1 — Foundation (`sea-auth`)**:
  - `SeaAuth` / `SeaAuthEngine` with zero uncontrolled global state, Kahn topological DAG `PluginManager`, typed `SeaAuthEventBus`, `defineConfig` / `resolveConfig` / `redactConfig`, and 43-code `ERROR_CATALOG` (`SeaAuthError.toPublicJSON()`).
- **Phase 2 — Core Authentication (`sea-auth`)**:
  - Argon2id password hashing (`@noble/hashes`) with OWASP baseline floors and automatic rehash-on-sign-in.
  - 256-bit CSPRNG opaque sessions persisted as SHA-256 verifiers (`hashVerifier: true`), sliding + absolute expiration, session rotation, multi-device management, single-use hashed email verification & password reset tokens, brute-force `(email, ip)` lockout, and CSRF/Origin/open-redirect guards.
- **Phase 3 — Database Adapters (`@sea-auth/adapters`, `@sea-auth/sqlite`, `@sea-auth/postgres`, `@sea-auth/mysql`, `@sea-auth/mongodb`, `@sea-auth/redis`)**:
  - Canonical `CORE_TABLES` schema, dialect-aware DDL generator, `SqlMigrationRunner`, prepared-statement SQL adapters, NoSQL injection-guarded MongoDB adapter, and Redis session/rate-limit/hybrid stores.
- **Phase 3.1 — ORM Ecosystem (`@sea-auth/drizzle`, `@sea-auth/prisma`)**:
  - Native Drizzle ORM (PostgreSQL, MySQL, SQLite) and Prisma ORM v5/v6 (PostgreSQL, MySQL, SQLite, MongoDB) adapters with custom table/field mapping, transaction delegation, and merge-safe schema generators.
- **Phase 4 & Framework Expansion — Official Framework Integrations**:
  - `@sea-auth/http` Web Standard Fetch + Node.js HTTP bridge and 10 official framework packages: `@sea-auth/seakit`, `@sea-auth/sveltekit`, `@sea-auth/nextjs`, `@sea-auth/nuxt`, `@sea-auth/hono`, `@sea-auth/elysia`, `@sea-auth/express`, `@sea-auth/fastify`, `@sea-auth/forge-fr` (ForgeJS), and `@sea-auth/zee` (Zee).
- **Phase 5 — Advanced Authentication Plugins**:
  - `@sea-auth/oauth` (PKCE S256, Web Crypto JWKS, account linking), `@sea-auth/google`, `@sea-auth/github`, `@sea-auth/microsoft`, `@sea-auth/facebook`, `@sea-auth/magic-link`, `@sea-auth/otp`, `@sea-auth/two-factor` (RFC 6238 TOTP + AES-256-GCM + backup codes), and `@sea-auth/passkey` (WebAuthn ES256/RS256 + `signCount` clone detection).
- **Phase 6 — Authorization System (`@sea-auth/rbac`)**:
  - Zero-dependency standalone and plugin RBAC/ABAC engine with compile-time permission unions, DAG role inheritance, explicit `deny` precedence, and multi-tenant organizations/invitations.
- **Phase 7 — Client SDK & CLI (`@sea-auth/client`, `@sea-auth/cli`)**:
  - Cookie-first SSR-safe Fetch client SDK with reactive `client.session` store, mobile Bearer token mode, and CLI (`init`, `generate`, `migrate`, `doctor`, `info`).
- **Phase 8 — Hardening, Benchmarks & Open Source Release**:
  - Full OWASP adversarial regression suite (`tests/owasp-security-suite.test.ts`), separated performance benchmarks (`npm run bench` & `npm run bench:db`), automated release readiness verifier (`npm run release:check`), official documentation portal with `/llm.txt` and `/llm-full.txt`, and CI/CD release pipeline.
- **Phase 9 — Starter Templates, Live-DB CI & Multi-Registry Packaging**:
  - Added turnkey starter applications under `examples/` (`nextjs-drizzle-postgres`, `seakit-sqlite`, `hono-cloudflare-workers`, `express-prisma-mysql`, `forgejs-auth`, `zee-auth`).
  - Added containerized Live-DB CI workflow (`.github/workflows/live-db-ci.yml` + `tests/live-db.contract.test.ts` + `npm run test:live-db`) verifying `tests/shared-dal-contract.ts` against live **PostgreSQL 16**, **MySQL 8.4**, **MongoDB 7**, and **Redis 7** instances.
  - Added 4-tier topological publishing (`scripts/publish-packages.mjs`) and public monorepo staging (`scripts/prepare-public-repo.mjs`).
- **Phase 10 — Edge Runtime & Serverless Database Adapters (`@sea-auth/d1`, `@sea-auth/libsql`, `@sea-auth/upstash`)**:
  - Completed pure Web Standard Edge compatibility audit (eliminating Node `Buffer` globals in favor of `TextEncoder`/`Uint8Array` and Web Crypto), verified across **22 Edge-targeted packages** via `esbuild` `platform: 'neutral'` bundling and restricted Web-Standard-only VM sandboxes (`tests/edge-compatibility.test.ts`).
  - Added `@sea-auth/d1` for **Cloudflare D1** prepared statements & `.batch()` transactions, `@sea-auth/libsql` for **Turso / libSQL** (HTTP, WebSocket, embedded replica `.sync()`), and `@sea-auth/upstash` for **Upstash Redis HTTP REST** (`.pipeline()`, session store, distributed rate limiter, and `createHybridUpstashAdapter`).
- **Phase 11 — UI Component Kits & Reactive Framework Hooks (`@sea-auth/react`, `@sea-auth/svelte`, `@sea-auth/vue`, `@sea-auth/ui`)**:
  - Added `@sea-auth/react` (`SeaAuthProvider`, `useSeaAuth`, `useSession`, `useUser`, `useOrganization`, `usePermission` with SSR `initialUser`/`initialSession` hydration).
  - Added `@sea-auth/svelte` (`createSvelteAuth`, `createSessionStore`, `createUserStore`, `createOrganizationStore`, `createPermissionStore` following Svelte's `Readable` store contract and `.current` snapshots).
  - Added `@sea-auth/vue` (`createSeaAuthPlugin`, `provideSeaAuth`, `runWithSeaAuth`, and Composition API composables for Vue 3 & Nuxt).
  - Added `@sea-auth/ui` with framework-agnostic headless state controllers and WCAG AA accessible Tailwind & `unstyled` React UI components (`AuthView`, `SignInForm`, `SignUpForm`, `MagicLinkForm`, `OtpVerificationForm`, `TwoFactorChallenge`, `PasskeyButton`, `PasskeyManager`, `OrganizationSwitcher`).
- **Phase 12 — Advanced API Security & Observability (`@sea-auth/api-keys`, `@sea-auth/jwt`, `@sea-auth/audit`)**:
  - Added `@sea-auth/api-keys` (`apiKeysPlugin`) with identifiable key prefixes, one-time plaintext issuance, SHA-256 hashed persistence (`keyHash`), expiration, revocation, atomic rotation, per-key sliding-window rate limits, organization isolation, HTTP management routes (`/api-keys`, `/api-keys/revoke`, `/api-keys/rotate`, `/api-keys/verify`), and live least-privilege evaluation via `@sea-auth/rbac`.
  - Added `@sea-auth/jwt` (`jwtPlugin`) with Web Crypto `EdDSA` (Ed25519) and `ES256` (P-256) signing, automatic key rotation with grace-period overlap, `/.well-known/jwks.json`, `/jwt/token`, `/jwt/verify`, `/jwt/rotate`, and SSRF-safe `createRemoteJwksVerifier` blocking `alg: "none"`, HMAC key confusion, embedded `jwk`/`jku`/`x5u`/`x5c` header injection, and non-public/metadata JWKS URLs.
  - Added `@sea-auth/audit` (`auditPlugin`) subscribing to `SeaAuthEventBus` with serialized tamper-evident SHA-256 hash chaining (`verifyAuditChain`), recursive secret redaction (`sanitizeAuditMetadata`), parameterized SQL audit sink (`createSqlAuditStore`, `generateAuditSqlDdl`), SSRF-safe HMAC-SHA256 webhook sink (`createWebhookAuditSink`, `verifyAuditWebhookSignature`), OpenTelemetry span hooks (`tracer`, `onSpan`), and fail-closed `GET /audit/logs`.
- **Phase 13 — Enterprise B2B SSO, Provisioning, Admin & `v1.0.0` GA Stability (`@sea-auth/saml`, `@sea-auth/scim`, `@sea-auth/admin`)**:
  - Added `@sea-auth/saml` (`samlPlugin`) with Okta, Microsoft Entra ID, and Google Workspace SP presets, pure Web Standard strict XML parser blocking XXE/`<!DOCTYPE`, Exclusive XML Canonicalization (`exc-c14n#`), XSW1–XSW8 topological validation, Web Crypto RSA/ECDSA signature verification, SP-initiated `InResponseTo` CSRF binding, and single-use assertion replay rejection.
  - Added `@sea-auth/scim` (`scimPlugin`) implementing tenant-isolated SCIM 2.0 (`RFC 7643`/`7644`) discovery, User, and Group provisioning endpoints synced directly with `@sea-auth/rbac` organizations and teams, SHA-256 hashed tenant Bearer tokens (`sa_scim_*`), safe allowlisted filter evaluation blocking prototype injection, and automatic session revocation on deprovisioning.
  - Added `@sea-auth/admin` (`adminPlugin`) for audited user administration (`banUser`, `unbanUser`, `setUserRole`, `revokeUserSessions`, `deleteUser`) and time-bounded, non-extendable user impersonation (`absoluteExpiresAt`) with mandatory audit claims, rank-ceiling privilege-escalation locks, anti-chained-impersonation protection, immediate session revocation on ban, and `saml:*`/`scim:*`/`admin:*` audit coverage in `@sea-auth/audit`.
  - Finalized `v1.0.0` GA readiness with `docs/MIGRATION_V1.md` (`0.x -> 1.0.0` migration & API freeze reference), cross-package SemVer contract verification (`tests/api-freeze.test.ts`), expanded OWASP regression checks, **25 Edge-compatible packages**, and **45 workspace packages** passing `npm run release:check`.

  - Verified **42 workspace packages**, **22 Edge-compatible packages**, **54 test files (213 tests)**, and expanded OWASP negative security regression coverage.
