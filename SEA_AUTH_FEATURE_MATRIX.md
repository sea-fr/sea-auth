# Sea Auth — Verified Feature Matrix (`SEA_AUTH_FEATURE_MATRIX.md`)

Every entry below is audited directly against source code in `packages/` (Phases 1–13 complete across 45 workspace packages; `v1.0.0` GA ready).

Status legend:
- **Implemented**: Built, strictly type-checked (`tsc --noEmit`), and covered by passing Vitest suites.
- **Partially Implemented**: Core interface or partial runtime coverage exists; additional work noted explicitly.
- **Planned / Not Implemented**: Reserved for post-GA (`v1.x+`) enhancements; never documented as shipped.

---

## 1. Core Authentication (`sea-auth`)

| Feature | Package | Status | Notes |
| --- | --- | --- | --- |
| `SeaAuth()` engine & lifecycle (`init`, `destroy`) | `sea-auth` | Implemented | Minimal runtime deps (`@noble/hashes` only) |
| Sign Up / Sign In / Sign Out | `sea-auth` | Implemented | Argon2id password hashing + server-side sessions |
| Get Session / Get User | `sea-auth` | Implemented | Verifies SHA-256 hashed 256-bit CSPRNG token |
| Change Password / Forgot Password / Reset Password | `sea-auth` | Implemented | Single-use hashed tokens + anti-enumeration |
| Email Verification (`requestEmailVerification`, `verifyEmail`) | `sea-auth` | Implemented | Atomic single-use token consumption |
| Account Management (`updateAccount`, `deleteAccount`) | `sea-auth` | Implemented | Password re-verification required for deletion |
| Multi-Device Sessions (`listSessions`, `revokeSession`, `revokeAllSessions`) | `sea-auth` | Implemented | Ownership checks + concurrent session cap |
| Session Rotation & Sliding/Absolute Expiration | `sea-auth` | Implemented | `refreshSession({ rotateToken })` |
| Transparent Argon2id Rehash on Upgrade | `sea-auth` | Implemented | Automatically rehashes when parameters increase |
| Origin / CSRF & Open-Redirect Guards | `sea-auth` | Implemented | `validateRequestOrigin`, `validateRedirectUrl` |
| Rate Limiting & Brute-Force Cooldown | `sea-auth` | Implemented | In-memory default + `@sea-auth/redis` & `@sea-auth/upstash` stores |
| Config Validation & Secret Redaction (`redactConfig`) | `sea-auth` | Implemented | Enforces >= 32-char secret entropy |
| Typed Event Bus & Kahn DAG Plugin Engine | `sea-auth` | Implemented | Cycle detection, route collision check, LIFO teardown |

---

## 2. Database, Edge & ORM Ecosystem

| Feature | Package | Status | Notes |
| --- | --- | --- | --- |
| Database Abstraction Layer & SQL DDL/Migration Runner | `@sea-auth/adapters` | Implemented | `CORE_TABLES`, `SqlMigrationRunner` (`up`/`down`/`status`) |
| Native SQLite Adapter (`node:sqlite`, `better-sqlite3`, `bun:sqlite`) | `@sea-auth/sqlite` | Implemented | Tested live against Node built-in `node:sqlite` |
| Native PostgreSQL Adapter (`pg`, Neon, PGlite) | `@sea-auth/postgres` | Implemented | `$1..$N` parameterized queries, `JSONB`/`TIMESTAMPTZ` |
| Native MySQL / MariaDB Adapter (`mysql2/promise`) | `@sea-auth/mysql` | Implemented | `?` prepared statements, InnoDB `utf8mb4` |
| Native MongoDB Adapter (`mongodb`) | `@sea-auth/mongodb` | Implemented | NoSQL string guards + unique/TTL index setup |
| Redis Session Store, Rate Limit Store & Hybrid Adapter | `@sea-auth/redis` | Implemented | `createHybridRedisAdapter` composes primary DB + Redis |
| Cloudflare D1 Edge SQL Adapter | `@sea-auth/d1` | Implemented | `D1Database` prepared bindings + atomic `.batch()` |
| Turso / libSQL Serverless SQL Adapter | `@sea-auth/libsql` | Implemented | HTTP, WebSocket, interactive `transaction('write')`, replica `.sync()` |
| Upstash Redis HTTP REST & Hybrid Edge Store | `@sea-auth/upstash` | Implemented | Web Standard `fetch()` REST + `.pipeline()` + `RateLimitStore` |
| Drizzle ORM Adapter (PostgreSQL, MySQL, SQLite) | `@sea-auth/drizzle` | Implemented | `drizzleAdapter()`, custom table/field mapping, Drizzle Kit ownership |
| Prisma ORM Adapter (PostgreSQL, MySQL, SQLite, MongoDB) | `@sea-auth/prisma` | Implemented | `prismaAdapter()`, Prisma v5/v6 peer dep, Prisma Migrate ownership |

---

## 3. Official Framework Integrations

| Framework | Package | Status | Notes |
| --- | --- | --- | --- |
| Web Standard HTTP / Node Bridge | `@sea-auth/http` | Implemented | 16 core REST routes + dynamic plugin routing |
| Sea Framework (Seakit) | `@sea-auth/seakit` | Implemented | First-class `createSeaAuthHandle`, `createSeaAuthEndpoint`, `requireSession`, `requirePermission` |
| Hono | `@sea-auth/hono` | Implemented | Middleware, handler, and route guard |
| Express (4 / 5) | `@sea-auth/express` | Implemented | Verified live against Express HTTP server |
| Fastify | `@sea-auth/fastify` | Implemented | Plugin decorator `request.seaAuth` + `preHandler` guard |
| Elysia | `@sea-auth/elysia` | Implemented | `.derive()` context + `beforeHandle` guard |
| Next.js (App Router) | `@sea-auth/nextjs` | Implemented | Route handlers + DAL-verified `getServerSession` + `hasSessionCookie` |
| Nuxt (Nitro / h3) | `@sea-auth/nuxt` | Implemented | Nitro handler, middleware, `getNuxtSession`, `requireNuxtSession` |
| SvelteKit | `@sea-auth/sveltekit` | Implemented | `sequence()`-composable `createSvelteKitHandle` + endpoint handlers |
| ForgeJS (`@forge-fr`) | `@sea-auth/forge-fr` | Implemented | `mountForgeAuth`, `ForgeContext` keys, `AuthIdentityKey` bridge, `AuthStrategy`, role/permission guards |
| Zee (`@zee-js/zee`) | `@sea-auth/zee` | Implemented | `zeeSeaAuth` plugin, `.derive()` `ctx.user`/`ctx.session`, `{ auth, roles, permissions }` macros, guards |

---

## 4. Authentication, API Security, Audit & Authorization Plugins

| Feature | Package | Status | Notes |
| --- | --- | --- | --- |
| OAuth 2.0 + OIDC Engine | `@sea-auth/oauth` | Implemented | Mandatory PKCE S256, hashed state/nonce, Web Crypto JWKS, SSRF guard |
| Google OAuth Provider | `@sea-auth/google` | Implemented | OIDC claims + verified email checks |
| GitHub OAuth Provider | `@sea-auth/github` | Implemented | `/user/emails` verified primary email fallback |
| Microsoft OAuth Provider | `@sea-auth/microsoft` | Implemented | Tenant OIDC configuration |
| Facebook OAuth Provider | `@sea-auth/facebook` | Implemented | HMAC-SHA256 `appsecret_proof` |
| Magic Link Passwordless | `@sea-auth/magic-link` | Implemented | 256-bit SHA-256 hashed single-use links + anti-enumeration |
| Email & Phone OTP | `@sea-auth/otp` | Implemented | `otpPlugin`, `emailOtpPlugin`, `phoneOtpPlugin`, lockout & cooldown |
| Two-Factor Authentication (TOTP & Backup Codes) | `@sea-auth/two-factor` | Implemented | RFC 6238 TOTP, AES-256-GCM encrypted secrets, replay guard |
| Passkeys (WebAuthn / FIDO2) | `@sea-auth/passkey` | Implemented | Web Crypto ES256 & RS256, `signCount` clone detection |
| Prefixed Scoped API Keys & Service Tokens | `@sea-auth/api-keys` | Implemented | SHA-256 persistence, atomic rotation, per-key rate limit, `@sea-auth/rbac` least-privilege |
| Stateless EdDSA/ES256 JWT & JWKS Rotation | `@sea-auth/jwt` | Implemented | `/.well-known/jwks.json`, grace-period rotation, SSRF-safe `createRemoteJwksVerifier` |
| Security Audit Logs & OpenTelemetry Spans | `@sea-auth/audit` | Implemented | Hash-chained `SeaAuthEventBus` logs, secret redaction, SQL & HMAC webhook sinks |
| RBAC, ABAC Policies & Multi-Tenancy | `@sea-auth/rbac` | Implemented | Standalone zero-dep module + optional `rbacPlugin()` & `toSeakitChecker()` |
| Enterprise SAML 2.0 SSO | `@sea-auth/saml` | Implemented | Okta, Entra ID & Google presets, Exc-C14N, XSW1–XSW8 & XXE defenses, replay cache |
| Enterprise SCIM 2.0 Provisioning | `@sea-auth/scim` | Implemented | RFC 7643/7644 Users & Groups synced to `@sea-auth/rbac` Teams with tenant isolation |
| Audited Admin & User Impersonation | `@sea-auth/admin` | Implemented | Rank-ceiling escalation locks, immediate ban revocation, non-extendable impersonation |

---

## 5. Client Tooling, UI Component Kits & Release Readiness

| Feature | Package / Scope | Status | Notes |
| --- | --- | --- | --- |
| Fetch Client SDK (Cookie-First, SSR-Safe) | `@sea-auth/client` | Implemented | Zero runtime deps, reactive `client.session`, plugin clients |
| Reactive Framework Bindings (`React`, `Svelte`, `Vue`) | `@sea-auth/{react,svelte,vue}` | Implemented | React hooks + SSR hydration, Svelte `Readable` stores, Vue plugin & composables |
| UI Component Kit & Headless Controllers | `@sea-auth/ui` | Implemented | WCAG AA Tailwind & `unstyled` components + headless state controllers |
| Developer CLI (`init`, `generate`, `migrate`, `doctor`, `info`) | `@sea-auth/cli` | Implemented | Strict path confinement & secret redaction |
| Starter Templates & Containerized Live-DB CI | `examples/*` · `.github/workflows/live-db-ci.yml` | Implemented | 6 starters + live PostgreSQL 16, MySQL 8.4, MongoDB 7, Redis 7 verification |
| OWASP Adversarial Suite, API Freeze, Edge Audit & 45-Package Release Readiness | Workspace-wide | Implemented | Verified by `tests/owasp-security-suite.test.ts`, `tests/api-freeze.test.ts`, `tests/edge-compatibility.test.ts` (25 Edge pkgs), `tests/release-readiness.test.ts`, `docs/MIGRATION_V1.md`, `npm run bench`, and `npm run release:check` |
