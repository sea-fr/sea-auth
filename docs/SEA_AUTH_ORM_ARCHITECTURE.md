# Sea Auth — Phase 3.1 ORM Integration Architecture

> **Status**: Locked Design (Stage 2 — Architecture)  
> **Packages**: `@sea-auth/drizzle` (`packages/database/orm/drizzle`), `@sea-auth/prisma` (`packages/database/orm/prisma`), extended `@sea-auth/adapters` & `packages/cli` (`@sea-auth/cli`).

---

## 1. Layered Dependency Topology (Strict DAG)

```text
                        ┌──────────────────────┐
                        │   sea-auth (Core)    │
                        │  CoreDatabaseAdapter │
                        │  Zero ORM / DB Deps  │
                        └──────────┬───────────┘
                                   │
                        ┌──────────▼───────────┐
                        │  @sea-auth/adapters  │
                        │  Field Mappers, Row  │
                        │  Guards, Generators  │
                        └────┬────────────┬────┘
                             │            │
          ┌──────────────────▼──┐      ┌──▼────────────────────┐
          │  Native Adapters    │      │    ORM Adapters       │
          │  @sea-auth/postgres │      │  @sea-auth/drizzle    │
          │  @sea-auth/mysql    │      │    (peer: drizzle-orm)│
          │  @sea-auth/sqlite   │      │  @sea-auth/prisma     │
          │  @sea-auth/mongodb  │      │    (peer: @prisma/    │
          │  @sea-auth/redis    │      │     client)           │
          └─────────────────────┘      └───────────────────────┘
```

### Invariants
1. **Zero Core Coupling**: `sea-auth` never imports or references Drizzle or Prisma types.
2. **Existing Connection Reuse**: Both `drizzleAdapter(db, options)` and `prismaAdapter(prisma, options)` accept the application's already-configured ORM client instance and never spawn secondary connection pools.
3. **Session Storage Separation**: Both ORM adapters satisfy `CoreDatabaseAdapter` and compose directly with `createHybridRedisAdapter(ormAdapter, redis)` from `@sea-auth/redis` for high-throughput Redis sessions while keeping durable users, accounts, and tokens in the ORM database.
4. **Migration Ownership**:
   - Native drivers → `@sea-auth/adapters` (`SqlMigrationRunner`)
   - Drizzle ORM → **Drizzle Kit** (`drizzle-kit generate` / `drizzle-kit migrate`)
   - Prisma ORM (PostgreSQL, MySQL, SQLite) → **Prisma Migrate** (`prisma migrate dev` / `prisma migrate deploy`)
   - Prisma ORM (MongoDB) → **`prisma db push`** (MongoDB does not support Prisma Migrate SQL migration history)

---

## 2. Backward-Compatible DAL Extension (`AccountRecord`)

To support OAuth/external accounts and account linking alongside Users, Sessions, and Verifications without breaking Phase 3 native adapters:

```ts
export interface AccountRecord {
  readonly id: string;
  readonly userId: string;
  readonly providerId: string;
  readonly accountId: string;
  readonly accessToken: string | null;
  readonly refreshToken: string | null;
  readonly idToken: string | null;
  readonly accessTokenExpiresAt: Date | null;
  readonly refreshTokenExpiresAt: Date | null;
  readonly scope: string | null;
  readonly password: string | null;
  readonly createdAt: Date;
  readonly updatedAt: Date;
}
```

- `CoreDatabaseAdapter` adds `readonly accounts?: AccountRepository` with:
  - `create(input: CreateAccountInput): MaybePromise<AccountRecord>` (enforces unique `(providerId, accountId)`)
  - `findById(id: string): MaybePromise<AccountRecord | null>`
  - `findByProviderAccount(providerId: string, accountId: string): MaybePromise<AccountRecord | null>`
  - `findByUserId(userId: string): MaybePromise<readonly AccountRecord[]>`
  - `update(id: string, data: UpdateAccountInput): MaybePromise<AccountRecord | null>`
  - `delete(id: string): MaybePromise<boolean>`
  - `deleteByUserId(userId: string): MaybePromise<number>`

---

## 3. Normalized Model & Field Mapping Architecture

Both `@sea-auth/drizzle` and `@sea-auth/prisma` share a strict mapping validation layer:

1. **Canonical Keys → Application Fields**:
   - Each model (`user`, `session`, `account`, `verification`) defines a fixed set of **mandatory security fields** (e.g., `user.id`, `user.email`, `session.tokenHash`, `session.expiresAt`, `verification.tokenHash`, `verification.consumedAt`, `account.providerId`, `account.accountId`).
   - Users override only the fields that differ in their schema:
     ```ts
     fields: {
       user: { email: 'emailAddress', emailVerified: 'isEmailVerified' },
       session: { tokenHash: 'hashedToken', userId: 'ownerId' },
     }
     ```
2. **Fail-Fast Validation at Initialization**:
   - Reject empty or whitespace field names.
   - Reject duplicate target column mappings within the same model (e.g., mapping both `id` and `email` to `"id"`).
   - For Drizzle: verify every resolved JS property exists on the supplied Drizzle table object (`table[mappedField] !== undefined`), throwing `SeaAuthConfigError('CONFIG_INVALID')` immediately if missing.
   - For Prisma: verify every required model delegate (`user`, `session`, `verification`, and `account` when configured) exists on the Prisma client and exposes the required methods (`create`, `findUnique`/`findFirst`, `findMany`, `update`, `updateMany`, `delete`, `deleteMany`), throwing `SeaAuthConfigError('CONFIG_INVALID')` immediately on invalid mappings.
3. **Security Constraint Preservation**:
   - All filter parameters pass through `assertStrictString()` before hitting Drizzle or Prisma query objects (blocking prototype/operator payloads).
   - Custom field names are strictly allowlisted from the validated mapping table — never derived from user request input.

---

## 4. `@sea-auth/drizzle` Package Architecture

```text
packages/database/orm/drizzle/
├── package.json         # peerDependencies: { "drizzle-orm": ">=0.30.0 <1.0.0", "sea-auth": "0.1.0" }
├── tsconfig.json
├── tsconfig.build.json
├── README.md
├── src/
│   ├── types/index.ts         # DrizzleProvider, DrizzleAdapterOptions, DrizzleDbLike, DrizzleTableLike
│   ├── errors/index.ts        # Recursive error-cause unwrapping -> SeaAuthDatabaseError
│   ├── mapping/index.ts       # Table resolution (explicit `tables` or `schema` auto-discovery) + field mapping
│   ├── dialect/index.ts       # Dialect capabilities (postgres/mysql/sqlite returning, boolean/json/date coercion)
│   ├── transaction/index.ts   # Dialect-safe transaction runner (never silently falls back to non-TX)
│   ├── schema/index.ts        # Prebuilt default Drizzle schemas (pg, mysql, sqlite) + generator re-exports
│   ├── adapter.ts             # drizzleAdapter(db, options) -> DrizzleDatabaseAdapter
│   └── index.ts
└── tests/
    └── drizzle-adapter.test.ts
```

### Dialect Behavior Matrix
| Dialect | `returning()` Support | JSON Column Handling | Date Handling | Unique Error Signals |
|---|---|---|---|---|
| `postgres` | Native `.returning()` | Native `jsonb` object | `Date` (`timestamp with time zone`) | `23505` |
| `sqlite` | Native `.returning()` (SQLite >= 3.35) | JSON string or object (auto-detected) | `Date` or ISO string / epoch ms | `SQLITE_CONSTRAINT_UNIQUE`, `2067`, `/UNIQUE constraint failed/i` |
| `mysql` | **No** `UPDATE/INSERT RETURNING` → write + read-back | Native `json` object or string | `Date` (`datetime(3)`) | `ER_DUP_ENTRY`, `1062` |

---

## 5. `@sea-auth/prisma` Package Architecture

```text
packages/database/orm/prisma/
├── package.json         # peerDependencies: { "@prisma/client": ">=5.0.0 <7.0.0", "sea-auth": "0.1.0" }
├── tsconfig.json
├── tsconfig.build.json
├── README.md
├── src/
│   ├── types/index.ts         # PrismaProvider, PrismaAdapterOptions, PrismaClientLike, PrismaDelegateLike
│   ├── errors/index.ts        # P2002 -> DATABASE_CONFLICT, P2025 -> not-found helper, P2003/P2034
│   ├── mapping/index.ts       # Model delegate validation + bidirectional record <-> Prisma payload mapping
│   ├── provider/index.ts      # Provider capability matrix (postgres, mysql, sqlite, mongodb)
│   ├── transaction/index.ts   # Interactive $transaction(async (tx) => ...) with nested TX detection
│   ├── adapter.ts             # prismaAdapter(prisma, options) -> PrismaDatabaseAdapter
│   └── index.ts
└── tests/
    └── prisma-adapter.test.ts
```

### Prisma Error & Transaction Rules
- **`P2002`** → `SeaAuthDatabaseError('DATABASE_CONFLICT')`.
- **`P2025`** on `update` / `delete` → returns `null` / `false` (matching `CoreDatabaseAdapter` contract).
- **`P2034`** (transaction conflict/deadlock) → `SeaAuthDatabaseError('DATABASE_TRANSACTION_FAILED')`.
- **Atomic `consumeByTokenHash`**: executes inside `$transaction` (when not already inside one) using conditional `updateMany({ where: { tokenHash, purpose, consumedAt: null, expiresAt: { gt: now } }, data: { consumedAt: now } })`; only if `count === 1` does it return the consumed record.
- **MongoDB Compatibility**: maps canonical `id` cleanly (Prisma maps `@id @map("_id")` to `id` in generated client delegates), handles standalone-server transaction errors explicitly (`DATABASE_TRANSACTION_FAILED` with replica-set guidance), and documents `prisma db push` workflow.

---

## 6. Merge-Safe Schema Generation & CLI

Located in `packages/database/adapters/src/orm-generators/` and exposed via `packages/cli` (`sea-auth generate --orm drizzle|prisma --provider <provider>`):

- **Deterministic output**: fixed model ordering (`user`, `session`, `account`, `verification`, then sorted plugin models).
- **Conflict detection & merge-safe mode**:
  - Scans existing Drizzle TypeScript files (`pgTable|mysqlTable|sqliteTable` exports/table names) and existing `schema.prisma` files (`model <Name> { ... }`).
  - Reports every existing model conflict cleanly without silently clobbering user fields.
  - Supports `mode: 'safe-append'` (only appends missing models, preserving all existing models & custom fields untouched) and `overwrite: false` by default.
- **Validation**: verifies balanced braces, required security fields (`@unique` on `email`/`tokenHash`, `@@unique([providerId, accountId])`, `onDelete: Cascade`), and valid provider syntax before writing output.
