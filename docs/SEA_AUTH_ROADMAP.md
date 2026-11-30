# Sea Auth — Phased Development Roadmap

Each phase must satisfy all Acceptance Criteria and pass TypeScript strict checks + Vitest suites before advancing to the next phase.

---

## Phase 1 — Foundation (Completed)
**Goal**: Establish monorepo workspace, strict TypeScript discipline, zero-dependency core architecture, config validation & redaction, error hierarchy, typed event bus, and DAG-based isolated plugin engine.

**Deliverables**:
- Monorepo configuration (`pnpm-workspace.yaml`, `tsconfig.base.json`, `vitest.config.ts`, package build script).
- Architecture, API, Security, Roadmap, and ADR documentation (including audited Seakit `budhijokos/sea` contract).
- `packages/core` (`sea-auth`):
  - Error system (`SeaAuthError`, subclasses, error codes, `toPublicJSON()`).
  - Configuration system (duration parser, secure defaults, validation, `redactConfig()`).
  - Event system (typed `SeaAuthEventBus`, declaration merging, error isolation).
  - Plugin architecture (`PluginManager`, Kahn topological DAG, cycle/conflict/semver/route collision checks, hook isolation, LIFO teardown).
  - Core `SeaAuthEngine` lifecycle (`init`, `destroy`, `matchRoute`, `getExtension`, `getDiagnostics`).
- Comprehensive Vitest unit test suite covering all Phase 1 invariants.

**Acceptance Criteria**:
- Minimal audited runtime dependencies in `packages/core`.
- `tsc --noEmit` passes in strict mode (`strict`, `exactOptionalPropertyTypes`, `noUncheckedIndexedAccess`).
- 100% of Vitest unit tests pass with security negative tests (secret entropy, path traversal, open redirect origins, cycle detection, error isolation, secret redaction).

---

## Phase 2 — Core Authentication (Completed)
**Goal**: Implement core user & session lifecycle with Argon2id password security and server-side hashed sessions.
- Full `CoreDatabaseAdapter` repository contract + transaction-capable `createMemoryAdapter()`.
- Audited Argon2id PHC password hashing (`@noble/hashes/argon2`) + automatic transparent rehash on parameter upgrade + configurable password policy & expiration.
- User lifecycle: `signUp`, `signIn`, `signOut`, `getSession`, `getUser`, `updateAccount`, `deleteAccount`, `changePassword`.
- Server-side CSPRNG 256-bit session tokens stored as SHA-256 verifiers, sliding + absolute expiration, session rotation, device metadata parsing, concurrent session caps, ownership-checked single & bulk revocation.
- Single-use hashed email verification and password reset tokens with atomic consumption (replay-immune) and anti-enumeration responses.
- Rate limiting, abuse-resistant `(email, ip)` brute-force cooldown, distributed credential stuffing detection, timing attack mitigation, Origin/CSRF & open-redirect guards.

---

## Phase 3 — Database Adapters (Completed)
**Goal**: Implement database abstraction contract, migration engine, and official adapters.
- `@sea-auth/adapters`: Canonical `CORE_TABLES` schema metadata, strict SQL identifier validation (`assertSafeSqlIdentifier`), NoSQL string guards (`assertStrictString`), dialect-aware SQL DDL generator (`postgres`, `sqlite`, `mysql`), and `SqlMigrationRunner` (`up`, `down`, `status`).
- `@sea-auth/sqlite`: Prepared-statement SQLite adapter natively compatible with Node.js `node:sqlite` (`DatabaseSync`), `better-sqlite3`, and `bun:sqlite`, with `PRAGMA foreign_keys = ON`, `BEGIN IMMEDIATE` + nested `SAVEPOINT` transactions, and real SQLite integration tests.
- `@sea-auth/postgres`: `$1..$N` parameterized PostgreSQL adapter (`pg`, Neon, PGlite) with `JSONB`/`TIMESTAMPTZ`, atomic `UPDATE ... RETURNING *` token consumption, connection-scoped transactions with guaranteed `release()`, and `23505` conflict mapping.
- `@sea-auth/mysql`: Prepared `?` MySQL/MariaDB adapter (`mysql2/promise`) with InnoDB `utf8mb4` schema, `affectedRows === 1` atomic token consumption, connection-scoped transactions, and `ER_DUP_ENTRY`/`1062` conflict mapping.
- `@sea-auth/mongodb`: Official MongoDB driver adapter with strict string guards against NoSQL operator injection, atomic `findOneAndUpdate` token consumption, `ensureIndexes()` unique + TTL index provisioning, `11000` conflict mapping, and optional `ClientSession` transactions.
- `@sea-auth/redis`: Redis session repository (`EX` TTL + per-user session sets), distributed `createRedisRateLimitStore`, and `createHybridRedisAdapter` composing a durable primary DB with Redis hot sessions.

---

## Phase 3.1 — ORM Ecosystem Integration (Completed)
**Goal**: Extend the Sea Auth Database Abstraction Layer with official Drizzle ORM and Prisma ORM adapters, merge-safe schema generation, and CLI tooling without introducing ORM dependencies into Core.
- Backward-compatible DAL extension: `AccountRecord`, `AccountRepository`, and optional `accounts` repository on `CoreDatabaseAdapter` + hybrid Redis forwarding.
- `@sea-auth/drizzle`: PostgreSQL, MySQL, and SQLite adapter reusing the application's existing Drizzle `db` instance (`drizzle-orm >=0.30.0` peer dependency), custom table & field mapping with eager column validation, nested `err.cause` error normalization, native `db.transaction()` without silent fallback, and Drizzle Kit migration ownership.
- `@sea-auth/prisma`: PostgreSQL, MySQL, SQLite, and MongoDB adapter reusing the application's existing `PrismaClient` (`@prisma/client >=5.0.0 <7.0.0` peer dependency), custom model delegate & field mapping, `P2002`/`P2025`/`P2034` & MongoDB replica-set error normalization, interactive `$transaction`, SQLite JSON encoding, and Prisma Migrate / `db push` ownership.
- Merge-safe deterministic ORM schema generators (`generateDrizzleSchema`, `mergeDrizzleSchema`, `generatePrismaSchema`, `mergePrismaSchema`, `validatePrismaSchemaSyntax`) + `@sea-auth/cli` (`sea-auth generate --orm drizzle|prisma --provider ...`) that never overwrites existing schemas without explicit `--force` confirmation.
- Shared DAL contract tests verified across Native SQLite, real `drizzle-orm` + `node:sqlite`, and `node:sqlite`-backed Prisma runtime, plus compile-time TypeScript inference tests, reproducible adapter benchmarks (`npm run bench:db`), and complete `docs/database/*` guides.

---

## Phase 4 — Official Framework Integrations (Completed)
**Goal**: Ship thin, zero-core-coupling framework adapters leveraging native APIs.
- `@sea-auth/http`: Shared Web Standard Fetch handler for all 16 core REST routes + dynamic plugin routes, Node.js `IncomingMessage`/`ServerResponse` bridge (raw streams & pre-parsed JSON bodies), CSRF/Origin + `Origin: null` blocking, OWASP headers (`Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Vary: Cookie, Origin`), `maxBodyBytes` cap, and `trustProxy`-gated IP extraction.
- `@sea-auth/seakit`: First-class native Seakit integration built on audited `@sea/kit` & `@sea/server/kit` contracts (`createSeaAuthHandle` composable with `sequence()`, `event.cookies` fallback, `event.locals.{session,user,auth}`, `createSeaAuthEndpoint`, `requireSession`, `requirePermission` supporting `redirect`/`error`/`fail`).
- `@sea-auth/express`: Express 4/5 middleware, route handler, and guards verified live against real Express HTTP traffic (`express@4.21.2`).
- `@sea-auth/hono`, `@sea-auth/fastify`, `@sea-auth/elysia`: Native middleware, request decorator plugin, `.derive()` context resolver, and open-redirect-safe route guards.
- `@sea-auth/nextjs`: App Router `{ GET, POST, PUT, PATCH, DELETE }` handler, DAL-verified `getServerSession`/`requireServerSession` (Next.js 14/15 `headers()` compatible, safe against middleware bypass flaws), and Edge-safe `hasSessionCookie` UX hint.
- `@sea-auth/nuxt` & `@sea-auth/sveltekit`: Nitro/h3 event handlers + server middleware and `sequence()`-composable SvelteKit `Handle` + endpoint handlers.

---

## Phase 5 — Advanced Authentication Plugins (Completed)
**Goal**: Implement standard-compliant authentication plugins on top of the Phase 1 Plugin Engine with zero Core bloat.
- `@sea-auth/oauth`: OAuth 2.0 + OIDC engine with mandatory PKCE S256, single-use hashed `state`/`nonce` bound to `providerId`, Web Crypto JWKS asymmetric ID token verification (`RS256`/`ES256`/`PS256`; blocks `alg: "none"`), SSRF provider URL guard, verified-only auto-link, and lockout-safe account linking/unlinking via `db.accounts`.
- `@sea-auth/google`, `@sea-auth/github`, `@sea-auth/microsoft`, `@sea-auth/facebook`: Official provider plugins (`dependencies: ['oauth']`) including GitHub `/user/emails` primary verified email fallback, Microsoft tenant OIDC, and Facebook HMAC-SHA256 `appsecret_proof`.
- `@sea-auth/magic-link`: Passwordless 256-bit CSPRNG SHA-256 hashed single-use links, atomic replay rejection, open-redirect guard, anti-enumeration, and rate limiting.
- `@sea-auth/otp`: Unified Email OTP & Phone OTP (`emailOtpPlugin` / `phoneOtpPlugin` presets) with rejection-sampled CSPRNG digits, salted keyed SHA-256 hashing, `maxAttempts` lockout invalidation, resend cooldown, and E.164 phone validation.
- `@sea-auth/two-factor`: RFC 6238 TOTP + RFC 4226 HOTP verified against official RFC 6238 test vectors, AES-256-GCM at-rest secret encryption, strict step-replay rejection, single-use hashed backup recovery codes, and two-step login challenges.
- `@sea-auth/passkey`: W3C WebAuthn / FIDO2 passkeys (`ES256` + `RS256` Web Crypto verification), `clientDataJSON` & `authenticatorData` (`rpIdHash`, `UP`, `UV`) checks, monotonic `signCount` clone detection, and ownership-checked trusted device management.

---

## Phase 6 — Authorization System (Completed)
**Goal**: Ship standalone, type-safe authorization module (`@sea-auth/rbac`).
- Zero-runtime-dependency `@sea-auth/rbac` package usable completely standalone or registered as an optional Sea Auth plugin (`rbacPlugin`) with authenticated HTTP routes (`/rbac/organizations`, `/rbac/check`, `/rbac/organizations/members`, `/rbac/invitations/accept`).
- `defineAccessControl` compile-time permission union inference (`"resource:action"`, `"resource:*"`, `"*"`), DAG role inheritance with circular-dependency detection, explicit `deny` precedence over wildcards, and dynamic ABAC policy evaluation with fail-closed error handling.
- Full multi-tenant organization, team membership, and single-use SHA-256 hashed invitation management with strict cross-tenant isolation, anti-privilege-escalation rank ceilings, last-owner lockout protection, and native `@sea-auth/seakit` `toSeakitChecker()` bridge.

---

## Phase 7 — Client SDK & CLI (Completed)
**Goal**: Complete developer tooling with zero Core bloat.
- `@sea-auth/client`: Zero-runtime-dependency, typed, cookie-first (`credentials: 'include'`), SSR-safe Fetch client SDK with reactive `client.session` store, structured `SeaAuthClientError` + `{ data, error }` / `unwrapResult()` ergonomics, custom `fetch` & async SSR `headers` factories, full Core + Phase 5/6 plugin endpoints, and extensible `createClientPlugin()` support.
- `@sea-auth/cli`: Full developer CLI (`sea-auth init | generate | migrate | doctor | info`) with framework/DB scaffolding, merge-safe Drizzle & Prisma schema generation, deterministic SQL migration export + live `node:sqlite` `SqlMigrationRunner` execution, strict path confinement, and unconditional secret & connection-string redaction.

---

## Phase 8 — Hardening, Benchmarks & Open Source Release (Completed)
**Goal**: Production certification and npm release readiness.
- Full OWASP adversarial security regression suite (`tests/owasp-security-suite.test.ts`: session fixation, DB leak resistance, CSRF/Origin & `Origin: null` blocking, open redirects, SQL/NoSQL injection guards, single-use token & TOTP step replay, OAuth cross-provider mix-up & SSRF blocking, brute-force account lockout, and multi-tenant RBAC privilege escalation & IDOR resistance).
- Separated performance benchmarks (`npm run bench` / `scripts/benchmark-phase8.mjs` and `npm run bench:db` / `scripts/benchmark-adapters.mjs`: Engine init + Plugin DAG, Session lookup & rotation, 8 Framework adapter overheads, isolated Argon2id hashing at OWASP 19 MiB default vs 12 MiB floor, and RBAC permission evaluation).
- Open-source release readiness verification across all 32 workspace packages (`npm run release:check` / `scripts/verify-release.mjs` & `tests/release-readiness.test.ts` validating dual ESM/CJS + `.d.ts` declarations, MIT license, `sideEffects: false`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, and `.github/workflows/ci-release.yml`).
- Official documentation portal with AI Agent endpoints (`/llm.txt` and `/llm-full.txt`) and interactive Phase 1–8 Developer Workbench (`/workbench`).

