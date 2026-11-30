# Sea Auth — Verified Feature Matrix (`SEA_AUTH_FEATURE_MATRIX.md`)

Every entry below is audited directly against source code in `packages/` as of `v0.1.0` (Phases 1–7 complete; Phase 8 planned).

Status legend:
- **Implemented**: Built, strictly type-checked (`tsc --noEmit`), and covered by passing Vitest suites.
- **Partially Implemented**: Core interface or partial runtime coverage exists; additional work noted explicitly.
- **Planned / Not Implemented**: Scheduled for Phase 8 or future releases; never documented as shipped.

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
| Rate Limiting & Brute-Force Cooldown | `sea-auth` | Implemented | In-memory default + `@sea-auth/redis` store |
| Config Validation & Secret Redaction (`redactConfig`) | `sea-auth` | Implemented | Enforces >= 32-char secret entropy |
| Typed Event Bus & Kahn DAG Plugin Engine | `sea-auth` | Implemented | Cycle detection, route collision check, LIFO teardown |

---

## 2. Database & ORM Ecosystem

| Feature | Package | Status | Notes |
| --- | --- | --- | --- |
| Database Abstraction Layer & SQL DDL/Migration Runner | `@sea-auth/adapters` | Implemented | `CORE_TABLES`, `SqlMigrationRunner` (`up`/`down`/`status`) |
| Native SQLite Adapter (`node:sqlite`, `better-sqlite3`, `bun:sqlite`) | `@sea-auth/sqlite` | Implemented | Tested live against Node built-in `node:sqlite` |
| Native PostgreSQL Adapter (`pg`, Neon, PGlite) | `@sea-auth/postgres` | Implemented | `$1..$N` parameterized queries, `JSONB`/`TIMESTAMPTZ` |
| Native MySQL / MariaDB Adapter (`mysql2/promise`) | `@sea-auth/mysql` | Implemented | `?` prepared statements, InnoDB `utf8mb4` |
| Native MongoDB Adapter (`mongodb`) | `@sea-auth/mongodb` | Implemented | NoSQL string guards + unique/TTL index setup |
| Redis Session Store, Rate Limit Store & Hybrid Adapter | `@sea-auth/redis` | Implemented | `createHybridRedisAdapter` composes primary DB + Redis |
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

## 4. Authentication & Authorization Plugins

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
| RBAC, ABAC Policies & Multi-Tenancy | `@sea-auth/rbac` | Implemented | Standalone zero-dep module + optional `rbacPlugin()` & `toSeakitChecker()` |

---

## 5. Developer Tooling & Release Readiness

| Feature | Package / Scope | Status | Notes |
| --- | --- | --- | --- |
| Fetch Client SDK (Cookie-First, SSR-Safe) | `@sea-auth/client` | Implemented | Zero runtime deps, reactive `client.session`, plugin clients |
| Developer CLI (`init`, `generate`, `migrate`, `doctor`, `info`) | `@sea-auth/cli` | Implemented | Strict path confinement & secret redaction |
| Dedicated Framework UI Component Kits (React/Vue/Svelte prebuilt forms) | — | Planned / Not Implemented | Framework-agnostic `client.session` store is provided; UI kits are not shipped |
| Phase 8: OWASP Adversarial Suite, Separated Benchmarks & 32-Package Release Readiness | Workspace-wide | Implemented | Verified by `tests/owasp-security-suite.test.ts`, `tests/release-readiness.test.ts`, `npm run bench`, and `npm run release:check` |

