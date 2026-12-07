---
title: "Starter Templates & Live-DB CI"
slug: "starter-templates-and-live-db-ci"
category: "Getting Started"
version: "0.1.0"
canonical_url: "https://sea-auth.pages.dev/docs/starter-templates-and-live-db-ci"
markdown_url: "https://sea-auth.pages.dev/docs/starter-templates-and-live-db-ci.md"
topic_bundle: "https://sea-auth.pages.dev/llms-frameworks.txt"
api_index: "https://sea-auth.pages.dev/api-index.json"
package: "sea-auth"
estimated_tokens: 2237
---
# Starter Templates & Live-DB CI

> Clone production-ready starter templates under examples/ (Next.js + Drizzle, Seakit + SQLite + Passkeys, Hono Cloudflare Workers, Express + Prisma) and run the containerized PostgreSQL/MySQL/MongoDB/Redis contract CI suite.

- **Canonical URL**: https://sea-auth.pages.dev/docs/starter-templates-and-live-db-ci
- **Markdown URL**: https://sea-auth.pages.dev/docs/starter-templates-and-live-db-ci.md
- **Topic Bundle**: https://sea-auth.pages.dev/llms-frameworks.txt
- **Category**: Getting Started
- **Package**: `sea-auth`
- **Package Contract**: https://sea-auth.pages.dev/packages/sea-auth.md

## 1. Production-Ready Starter Templates (examples/)

Phase 9 ships turnkey starter applications inside the examples/ directory so teams can launch verified stacks in minutes without wiring boilerplate from scratch.

| Starter Directory | Stack & Adapters | Included Capabilities |
| --- | --- | --- |
| examples/nextjs-drizzle-postgres | Next.js 15 App Router + @sea-auth/nextjs + @sea-auth/drizzle + pg | DAL-verified requireServerSession(), canonical Drizzle PostgreSQL schema, and multi-tenant @sea-auth/rbac. |
| examples/seakit-sqlite | Seakit (@sea/kit) + @sea-auth/seakit + @sea-auth/sqlite (node:sqlite) | Zero-external-DB setup, automatic SqlMigrationRunner bootstrap, sequence() hooks, WebAuthn Passkeys, and RBAC. |
| examples/hono-cloudflare-workers | Cloudflare Workers + @sea-auth/hono + Wrangler | 100% Web Standard Request/Response middleware, D1/Upstash compatible auth endpoints, and Edge deploy scripts. |
| examples/express-prisma-mysql | Express 5 + @sea-auth/express + @sea-auth/prisma + MySQL | Interactive Prisma $transaction isolation, MySQL schema, and @sea-auth/two-factor TOTP + backup recovery codes. |
| examples/forgejs-auth & examples/zee-auth | @sea-auth/forge-fr & @sea-auth/zee | Single-pass session caching, ForgeContext / Zee .derive() context, and declarative RBAC route macros. |

```bash
// File: Terminal — Clone & Run Any Starter Template
# Example: Seakit + built-in node:sqlite + Passkeys (Node >= 22.13)
cd examples/seakit-sqlite
cp .env.example .env
npm install
npm run dev

# Example: Next.js App Router + Drizzle + PostgreSQL
cd examples/nextjs-drizzle-postgres
cp .env.example .env
npm install && npx drizzle-kit push
npm run dev
```

## 2. Live-DB CI Matrix (PostgreSQL 16, MySQL 8.4, MongoDB 7, Redis 7)

Beyond in-memory and embedded SQLite tests, .github/workflows/live-db-ci.yml executes tests/shared-dal-contract.ts via tests/live-db.contract.test.ts against live containerized database engines on every core/database push and pull request.

| Service Engine | Environment Variable | Verified Operations |
| --- | --- | --- |
| PostgreSQL 16 (postgres:16-alpine) | SEA_AUTH_TEST_POSTGRES_URL | JSONB/TIMESTAMPTZ queries, transaction rollbacks, 23505 conflict normalization, atomic token consumption |
| MySQL 8.4 (mysql:8.4) | SEA_AUTH_TEST_MYSQL_URL | InnoDB utf8mb4 DDL, affectedRows === 1 single-use tokens, ER_DUP_ENTRY conflict normalization |
| MongoDB 7 (mongo:7) | SEA_AUTH_TEST_MONGODB_URL | Strict string validation against operator injection, ensureIndexes() TTL/unique keys, atomic findOneAndUpdate |
| Redis 7 (redis:7-alpine) | SEA_AUTH_TEST_REDIS_URL | TTL EX hot session storage, per-user session sets, sliding updates, distributed rate-limit counters |

```bash
// File: Terminal — Run Live-DB Contract Tests Locally
export SEA_AUTH_TEST_POSTGRES_URL="postgres://sea_auth:sea_auth_test_password@127.0.0.1:5432/sea_auth_test"
export SEA_AUTH_TEST_MYSQL_URL="mysql://sea_auth:sea_auth_test_password@127.0.0.1:3306/sea_auth_test"
export SEA_AUTH_TEST_MONGODB_URL="mongodb://127.0.0.1:27017/sea_auth_test"
export SEA_AUTH_TEST_REDIS_URL="redis://127.0.0.1:6379"

npm run test:live-db
```

## Verified Exports & Anti-Hallucination Guardrails

- ONLY import symbols that appear in the Verified Exports list or in https://sea-auth.pages.dev/api-index.json.
- NEVER use subpath imports such as "sea-auth/client", "sea-auth/react", or "sea-auth/adapters/*"; every Sea Auth package exports exclusively from its package root (".").
- NEVER mix Better Auth (`betterAuth()`, `auth.api.getSession`), NextAuth (`NextAuth()`), or Lucia (`new Lucia()`) APIs into Sea Auth code.
- For this topic, install and import directly from `sea-auth` (v0.1.0).
- Verified symbols for this page: `Argon2idPasswordHasher`, `base64ToBytes`, `BruteForceGuard`, `bytesToBase64`, `bytesToBase64Url`, `constantTimeEqual`, `CoreAuthService`, `createArgon2idHasher`, `createEventBus`, `createMemoryAdapter`, `defineConfig`, `definePlugin` (+49 more in /api-index.json).

### Verified Runtime Exports from `sea-auth@0.1.0` (extracted from `.d.ts`)

| Symbol | Kind | Signature |
| --- | --- | --- |
| `Argon2idPasswordHasher` | `class` | `class Argon2idPasswordHasher implements PasswordHasher` |
| `base64ToBytes` | `function` | `function base64ToBytes(input: string): Uint8Array` |
| `BruteForceGuard` | `class` | `class BruteForceGuard` |
| `bytesToBase64` | `function` | `function bytesToBase64(bytes: Uint8Array, pad?: boolean): string` |
| `bytesToBase64Url` | `function` | `function bytesToBase64Url(bytes: Uint8Array): string` |
| `constantTimeEqual` | `function` | `function constantTimeEqual(a: string \| Uint8Array, b: string \| Uint8Array): boolean` |
| `CoreAuthService` | `class` | `class CoreAuthService` |
| `createArgon2idHasher` | `function` | `function createArgon2idHasher(params?: Partial<Argon2idParams>): Argon2idPasswordHasher` |
| `createEventBus` | `function` | `function createEventBus(options?: EventBusOptions): SeaAuthEventBus` |
| `createMemoryAdapter` | `function` | `function createMemoryAdapter(): CoreDatabaseAdapter` |
| `defineConfig` | `function` | `function defineConfig<const TPlugins extends readonly AnySeaAuthPlugin[] = readonly AnySeaAuthPlugin[]>(config: SeaAuthConfig<TPlugins>): SeaAuthConfig<TPlugins>` |
| `definePlugin` | `function` | `function definePlugin<const TId extends string, TOptions = undefined, TExtension extends Record<string, unknown> = Record<string, unknown>>(plugin: SeaAuthPlugin<TId, TOptions, TExtension>): SeaAuthPlugin<TId, TOptions,…` |
| `ERROR_CATALOG` | `const` | `const ERROR_CATALOG: Readonly<Record<SeaAuthErrorCode, ErrorDescriptor>>` |
| `extractSessionToken` | `function` | `function extractSessionToken(headers: HeadersInput \| undefined, cookieName: string, allowBearerToken?: boolean): string \| undefined` |
| `generateCsrfToken` | `function` | `function generateCsrfToken(): string` |
| `generateId` | `function` | `function generateId(prefix?: string): string` |
| `generateRandomBytes` | `function` | `function generateRandomBytes(length: number): Uint8Array` |
| `generateSecureToken` | `function` | `function generateSecureToken(byteLength?: number): string` |
| `hashTokenVerifier` | `function` | `function hashTokenVerifier(rawToken: string): string` |
| `isCoreDatabaseAdapter` | `function` | `function isCoreDatabaseAdapter(adapter: DatabaseAdapterContract \| undefined): adapter is CoreDatabaseAdapter` |
| `isSeaAuthError` | `function` | `function isSeaAuthError(value: unknown): value is SeaAuthError` |
| `MAX_DURATION_SECONDS` | `const` | `const MAX_DURATION_SECONDS: number` |
| `MemoryRateLimitStore` | `class` | `class MemoryRateLimitStore implements RateLimitStore` |
| `MIN_SECRET_LENGTH` | `unknown` | `export MIN_SECRET_LENGTH` |
| `normalizeAndValidateEmail` | `function` | `function normalizeAndValidateEmail(rawEmail: string): string` |
| `normalizeName` | `function` | `function normalizeName(rawName: string \| null \| undefined): string \| null` |
| `OWASP_ARGON2ID_DEFAULTS` | `const` | `const OWASP_ARGON2ID_DEFAULTS: Readonly<{ memoryCost: 19456; timeCost: 2; parallelism: 1; hashLength: 32; }>` |
| `OWASP_ARGON2ID_MINIMUMS` | `const` | `const OWASP_ARGON2ID_MINIMUMS: Readonly<{ memoryCost: 12288; timeCost: 2; parallelism: 1; hashLength: 32; }>` |
| `parseCookies` | `function` | `function parseCookies(cookieHeader: string \| null \| undefined): Readonly<Record<string, string>>` |
| `parseDeviceInfo` | `function` | `function parseDeviceInfo(userAgent: string \| null \| undefined): DeviceInfo \| null` |
| `parseDurationToSeconds` | `function` | `function parseDurationToSeconds(input: DurationInput, bounds: ParseDurationBounds): number` |
| `parseSemver` | `function` | `function parseSemver(version: string): ParsedSemver \| null` |
| … | … | 29 more exports in https://sea-auth.pages.dev/api-index.json |
