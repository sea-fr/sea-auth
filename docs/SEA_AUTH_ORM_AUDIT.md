# Sea Auth — Phase 3.1 ORM Ecosystem Repository Audit

> **Status**: Completed (Stage 1 — Audit)  
> **Scope**: Full repository inspection of `packages/core`, `packages/database/*`, build tooling, strict TypeScript configuration, and Vitest test infrastructure prior to implementing `@sea-auth/drizzle` and `@sea-auth/prisma`.

---

## 1. Existing Database Architecture

Sea Auth currently operates a 2-tier persistence architecture across 7 workspace packages:

1. **Core DAL Contracts (`packages/core`, npm package `sea-auth@0.1.0`)**:
   - Runtime dependencies: `@noble/hashes` only (zero database drivers, zero ORM packages).
   - `DatabaseAdapterContract` (`packages/core/src/types/common.ts`): adapter identity (`name`, `dialect`), `supportsTransactions`, and optional lifecycle hooks (`connect`, `disconnect`, `healthCheck`).
   - `CoreDatabaseAdapter` (`packages/core/src/database/adapter.ts`): strongly typed repository composition (`users`, `sessions`, `verificationTokens`) plus optional `transaction<T>(fn: (tx: CoreDatabaseAdapter) => Promise<T>): Promise<T>`.
   - `createMemoryAdapter()` (`packages/core/src/database/memory-adapter.ts`): snapshot-rollback transactional in-memory reference implementation.
   - Error normalization: `SeaAuthDatabaseError` (`DATABASE_NOT_CONFIGURED`, `DATABASE_QUERY_FAILED`, `DATABASE_TRANSACTION_FAILED`, `DATABASE_CONFLICT`), `SeaAuthConfigError`, and `SeaAuthValidationError`.

2. **Shared SQL Schema & Native Adapters (`packages/database/*`)**:
   - `@sea-auth/adapters`: canonical `CORE_TABLES` metadata, `assertSafeSqlIdentifier()`, `resolveTableNames()`, `generateCoreSqlMigrations()` (`postgres`, `sqlite`, `mysql`), `SqlMigrationRunner`, and `assertStrictString()` / row mappers.
   - `@sea-auth/sqlite`: synchronous prepared statements compatible with Node.js `node:sqlite` (`DatabaseSync`), `better-sqlite3`, and `bun:sqlite`; `PRAGMA foreign_keys = ON`; `BEGIN IMMEDIATE` + nested `SAVEPOINT`.
   - `@sea-auth/postgres`: `$1..$N` parameterized queries (`pg`, Neon, PGlite); `TIMESTAMPTZ` / `JSONB`; atomic `UPDATE ... RETURNING *`; `PoolClient` scoped transactions with guaranteed `release()`.
   - `@sea-auth/mysql`: `?` prepared statements (`mysql2/promise`); InnoDB `utf8mb4`; `affectedRows === 1` atomic token consumption; `PoolConnection` transactions.
   - `@sea-auth/mongodb`: official MongoDB driver contract with `assertStrictString` NoSQL operator injection guards, atomic `findOneAndUpdate`, `ensureIndexes()` unique + TTL provisioning, optional `ClientSession` transactions.
   - `@sea-auth/redis`: `createRedisSessionRepository` (`EX` TTL + per-user sets), `createRedisRateLimitStore`, and `createHybridRedisAdapter` composing a durable primary DB with Redis hot sessions.

3. **Build, Linking & Testing Infrastructure**:
   - `scripts/link-workspaces.mjs`: automatically discovers all `packages/**/package.json` recursively (supports nested `packages/database/orm/*`).
   - `scripts/build-package.mjs`: builds dual ESM (`dist/index.mjs`) + CJS (`dist/index.cjs`) via `esbuild` and emits `.d.ts` via `tsc -p tsconfig.build.json`, externalizing `node:*`, `dependencies`, `peerDependencies`, and `optionalDependencies`.
   - `tsconfig.base.json`: enforces `strict`, `exactOptionalPropertyTypes`, `noUncheckedIndexedAccess`, `noImplicitOverride`, `noFallthroughCasesInSwitch`, `noImplicitReturns`, `noUnusedLocals`, `noUnusedParameters`, and `verbatimModuleSyntax`.
   - `vitest.config.ts`: aliases workspace packages directly to `src/index.ts`; currently runs 14 test suites (69/69 tests passing).

---

## 2. Existing Database Contracts & Coverage Evaluation

| Capability | Current DAL Support | Assessment for ORM Integration |
|---|---|---|
| User CRUD (`create`, `findById`, `findByEmail`, `update`, `delete`) | `UserRepository` | Sufficient; maps cleanly to Drizzle & Prisma. |
| Session CRUD, tokenHash lookup, bulk user revoke, expired cleanup | `SessionRepository` | Sufficient; `findByUserId` requires ascending `createdAt` ordering and `revokedAt IS NULL` filter. |
| Single-use Verification Token atomic consume | `VerificationTokenRepository.consumeByTokenHash` | Critical security invariant. Must execute atomically (`UPDATE ... WHERE consumed_at IS NULL AND expires_at > now` or interactive transaction + conditional `updateMany`). |
| Linked External / Credential Accounts | **Missing** | **Gap**: `AccountRecord` & `AccountRepository` not yet in `CoreDatabaseAdapter`. Required by Phase 3.1 (`user`, `session`, `account`, `verification`) and Phase 5 OAuth/Account Linking. |
| Query filtering, ordering, pagination | Implicit in repo methods | Sufficient for core auth; `listByUserId` and optional pagination (`limit`/`offset`) on accounts/sessions can be added cleanly without breaking callers. |
| Transactions | `transaction?<T>(fn)` | Present, but ORM semantics differ significantly across Drizzle SQLite sync/async drivers, Drizzle PG/MySQL, and Prisma interactive `$transaction`. |
| Custom table / model names | Only SQL `tablePrefix`/`tableNames` | **Gap**: ORM adapters require mapping Drizzle Table objects (`tables: { user, session, account, verification }`) and Prisma delegate names (`models: { user, session, account, verification }`). |
| Custom field / column names | **Missing** | **Gap**: Existing row mappers hardcode canonical column names (`email_verified`, `token_hash`). ORM users need validated bidirectional field mapping (`fields: { user: { email: 'emailAddress' } }`). |
| ORM Schema Generation | **Missing** | **Gap**: Only raw SQL DDL exists; Drizzle TS schema and Prisma `.prisma` merge-safe generators are needed. |
| CLI (`packages/cli`) | Not yet created (scheduled Phase 7) | Schema generator API should live in `@sea-auth/adapters` and expose a clean CLI entry (`sea-auth generate --orm drizzle|prisma`) ready for Phase 7 expansion. |

---

## 3. Missing Capabilities for ORM Integration

1. **Backward-Compatible `AccountRecord` & `AccountRepository` Contract**:
   - Needed to persist linked provider accounts (`id`, `userId`, `providerId`, `accountId`, `accessToken`, `refreshToken`, `idToken`, `accessTokenExpiresAt`, `refreshTokenExpiresAt`, `scope`, `password`, `createdAt`, `updatedAt`) with unique `(providerId, accountId)` constraint enforcement.
   - Must be added as an **optional** property (`readonly accounts?: AccountRepository`) on `CoreDatabaseAdapter` so all Phase 3 native adapters remain 100% source- and binary-compatible without breaking changes.

2. **Normalized Bidirectional Field & Model Mapping Layer**:
   - Translates between Sea Auth's canonical domain records (`UserRecord`, `SessionRecord`, `AccountRecord`, `VerificationTokenRecord`) and arbitrary user-defined ORM table/model column names.
   - Must validate during adapter initialization that every mandatory security column (primary key `id`, unique `email`, `tokenHash`, `expiresAt`, `consumedAt`, `providerId`, `accountId`) is mapped and free of duplicate/conflicting target column names.

3. **ORM-Specific Atomic Token Consumption & Transaction Guards**:
   - **Drizzle**: PostgreSQL (`returning()`), SQLite (`returning()` / `changes`), and MySQL (`affectedRows` — MySQL does NOT support `UPDATE ... RETURNING`) have distinct write-return and transaction semantics. Drizzle SQLite synchronous drivers (`better-sqlite3`, `node:sqlite`) reject `async` callbacks inside native `db.transaction()` unless handled explicitly or run through async-capable drivers (`sqlite-proxy` / `libsql`). The adapter must explicitly detect and honor each dialect's transaction behavior rather than silently dropping atomicity.
   - **Prisma**: `prisma.verification.updateMany({ where: { tokenHash, purpose, consumedAt: null, expiresAt: { gt: now } }, data: { consumedAt: now } })` returns `{ count }`. Wrapping `updateMany` + `findFirst` inside `prisma.$transaction` (or conditional `count === 1` check) guarantees atomic single-use replay prevention across PostgreSQL, MySQL, SQLite, and MongoDB.

4. **ORM Error Normalization**:
   - Drizzle surfaces underlying driver errors (PostgreSQL `23505` / `23503`, MySQL `ER_DUP_ENTRY` / `1062`, SQLite `SQLITE_CONSTRAINT_UNIQUE` / `2067` / `SQLITE_CONSTRAINT_FOREIGNKEY`, including nested `err.cause` wrappers introduced in Drizzle v0.33+).
   - Prisma throws `PrismaClientKnownRequestError` with structured codes (`P2002` unique constraint, `P2025` record not found, `P2003` foreign key, `P2034` write conflict / transaction deadlock).

5. **Merge-Safe ORM Schema Generation**:
   - Must generate deterministic Drizzle (`pgTable`, `mysqlTable`, `sqliteTable`) and Prisma (`model User`, `model Session`, `model Account`, `model Verification`, plus MongoDB `@map("_id")` rules) schemas.
   - Must parse existing target schema files to detect existing models/tables, report conflicts, preserve custom user-defined fields, and refuse to overwrite unless explicitly confirmed.

---

## 4. Required Interface Extensions (Smallest Backward-Compatible Diff)

1. **`packages/core/src/types/common.ts`**:
   - Add `AccountRecord` interface (no ORM types, pure domain record).
2. **`packages/core/src/database/adapter.ts`**:
   - Add `CreateAccountInput`, `UpdateAccountInput`, and `AccountRepository`.
   - Add optional `readonly accounts?: AccountRepository` to `CoreDatabaseAdapter`.
   - Export new types from `packages/core/src/index.ts`.
3. **`packages/core/src/database/memory-adapter.ts`**:
   - Implement `accounts` repository + snapshot rollback inside `transaction()` so the reference adapter supports the full contract.
4. **`packages/database/adapters`**:
   - Add `accounts` table definition to `CORE_TABLES` (or export `ACCOUNT_TABLE` / include in schema generation while keeping existing 3-table native migration `001` intact and adding `002_accounts_table` or preserving native tests).
   - Add reusable normalized field-mapping validator (`field-mapping.ts`) and merge-safe Drizzle & Prisma schema generators (`orm-generators/`).
   - Zero changes to any existing Phase 3 native adapter public APIs.

---

## 5. Compatibility Risks & Mitigations

| Risk | Cause | Mitigation |
|---|---|---|
| Drizzle `err.cause` nesting | Newer Drizzle versions wrap DB errors inside `DrizzleQueryError { cause }` | Unwrap `err` and `err.cause` recursively (max depth 4) when classifying `23505`, `1062`, `2067`, `UNIQUE constraint failed`. |
| Drizzle SQLite sync vs async `db.transaction` | `better-sqlite3` Drizzle transactions forbid returning a Promise from callback | Support explicit transaction execution strategy per dialect (`postgres`, `mysql`, `sqlite`), detect sync-tx rejection clearly, and throw `SeaAuthDatabaseError('DATABASE_TRANSACTION_FAILED')` rather than silently executing non-transactionally. |
| MySQL lack of `UPDATE ... RETURNING` | MySQL 8 / MariaDB does not support `RETURNING` on `UPDATE` | Execute `UPDATE ... WHERE consumed_at IS NULL AND expires_at > ?`, check affected row count (`affectedRows === 1`), then read the updated row inside the same connection/transaction. |
| Prisma `update` / `delete` throwing `P2025` | Prisma throws `P2025` when updating/deleting a nonexistent row, whereas Sea Auth DAL returns `null` / `false` | Catch `P2025` exclusively on `update` / `delete` and return `null` / `false` to preserve exact DAL semantics. |
| Prisma MongoDB limitations | Prisma Migrate is unsupported for MongoDB (`prisma db push` required); MongoDB transactions require a replica set | Document MongoDB replica-set and `prisma db push` requirements explicitly; map MongoDB `_id` cleanly and detect standalone-server transaction errors clearly. |
| Core dependency contamination | Accidental import of `drizzle-orm` or `@prisma/client` inside `packages/core` | Keep `drizzle-orm` and `@prisma/client` strictly in `peerDependencies` of `@sea-auth/drizzle` and `@sea-auth/prisma`; verify `packages/core/package.json` stays `@noble/hashes`-only. |

---

## 6. Proposed Implementation Strategy

1. **Stage 2**: Author `docs/SEA_AUTH_ORM_ARCHITECTURE.md` locking package boundaries, mapping contracts, transaction rules, and error matrices.
2. **Backward-Compatible DAL Extension**: Add `AccountRecord` & optional `AccountRepository` to `sea-auth` + `createMemoryAdapter()`, and add field-mapping & schema-generator modules to `@sea-auth/adapters`.
3. **Stage 3 (`@sea-auth/drizzle`)**: Implement `packages/database/orm/drizzle` with modular `dialect/`, `schema/`, `mapping/`, `transaction/`, `errors/`, `types/`, `adapter.ts`, supporting PostgreSQL, MySQL, and SQLite via real `drizzle-orm` operators and real `node:sqlite` + `drizzle-orm/sqlite-proxy` integration tests.
4. **Stage 4 (`@sea-auth/prisma`)**: Implement `packages/database/orm/prisma` with modular `provider/`, `mapping/`, `transaction/`, `errors/`, `types/`, `adapter.ts`, supporting PostgreSQL, MySQL, SQLite, and MongoDB (Prisma v5/v6 compatible) with real SQLite-backed Prisma delegate & interactive transaction tests.
5. **Stage 5 & 6 (Schema Generation & Migration Ownership)**: Implement merge-safe Drizzle & Prisma schema generators (`packages/database/adapters/src/orm-generators/` + CLI runner `packages/cli` `sea-auth generate --orm drizzle|prisma --provider ...`) and document Drizzle Kit / Prisma Migrate / `prisma db push` ownership.
6. **Stage 7 (Contract, Type, Security & Benchmark Tests)**: Run a single shared DAL contract test suite across Native SQLite, Drizzle ORM, and Prisma ORM, plus compile-time `expectTypeOf` tests, OWASP security tests, and reproducible benchmarks.
7. **Stage 8 (Documentation & Release Readiness)**: Complete `docs/database/*`, per-package READMEs, workbench UI integration, full build (`ESM` + `CJS` + `.d.ts`), strict `tsc --noEmit`, and `compile_applet` + `lint_applet`.
