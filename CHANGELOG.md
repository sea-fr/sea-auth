# Changelog

All notable changes to the Sea Auth monorepo are documented in this file.
This project adheres to [Semantic Versioning](https://semver.org/).

## [0.1.0] — 2026-11-29

### Added

- **Phase 1 — Foundation (`sea-auth`)**:
  - `SeaAuth` / `SeaAuthEngine` with zero global state, Kahn topological DAG `PluginManager`, typed `SeaAuthEventBus`, `defineConfig` / `resolveConfig` / `redactConfig`, and 43-code `ERROR_CATALOG` (`SeaAuthError.toPublicJSON()`).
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
  - Full OWASP adversarial regression suite (`tests/owasp-security-suite.test.ts`), separated performance benchmarks (`npm run bench` & `npm run bench:db`), 32-package release readiness verifier (`npm run release:check`), official documentation portal with `/llm.txt` and `/llm-full.txt`, and CI/CD release pipeline.
