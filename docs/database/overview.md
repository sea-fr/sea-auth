# Sea Auth Database Architecture Overview

Sea Auth is **database-agnostic** and **ORM-agnostic** by design. The Core Authentication Engine (`sea-auth`) communicates exclusively with the **Database Abstraction Layer (DAL)** (`CoreDatabaseAdapter`) and never imports any database driver or ORM package.

```text
Sea Auth Core (sea-auth)
        │
Database Abstraction Layer (CoreDatabaseAdapter)
        ├── Native Database Drivers
        │     ├── @sea-auth/postgres
        │     ├── @sea-auth/mysql
        │     ├── @sea-auth/sqlite
        │     ├── @sea-auth/mongodb
        │     └── @sea-auth/redis (Session Store / Rate Limiter / Hybrid)
        ├── Drizzle ORM Adapter
        │     └── @sea-auth/drizzle (PostgreSQL, MySQL, SQLite)
        └── Prisma ORM Adapter
              └── @sea-auth/prisma (PostgreSQL, MySQL, SQLite, MongoDB)
```

## Choosing a Database Strategy

| Approach | Package(s) | Best When | Migration Owner |
| --- | --- | --- | --- |
| **Native Drivers** | `@sea-auth/postgres`, `@sea-auth/mysql`, `@sea-auth/sqlite`, `@sea-auth/mongodb` | You want minimal runtime overhead, direct SQL/driver control, or do not use an ORM | Sea Auth built-in `SqlMigrationRunner` |
| **Drizzle ORM** | `@sea-auth/drizzle` | Your app already defines tables in Drizzle TypeScript schema and uses `drizzle-kit` | Drizzle Kit |
| **Prisma ORM** | `@sea-auth/prisma` | Your app already uses `PrismaClient` (v5/v6) and `schema.prisma` | Prisma Migrate (SQL) / `prisma db push` (MongoDB) |
| **Hybrid + Redis** | `createHybridRedisAdapter(primary, redis)` | You store users/accounts in SQL/Mongo (Native, Drizzle, or Prisma) and want sub-millisecond Redis session lookups & TTL revocation | Primary adapter's owner (Redis keys use automatic TTL) |

## Core Models

Sea Auth persists four logical entities through the DAL:

1. **`user`** (`UserRepository`) — Core identity, normalized email, verification flag, Argon2id password hash, and JSON metadata.
2. **`session`** (`SessionRepository`) — Server-side sessions storing only SHA-256 `tokenHash` verifiers, sliding/absolute expirations, device metadata, and revocation timestamps.
3. **`verification`** (`VerificationTokenRepository`) — Single-use hashed verification and password-reset tokens with atomic replay-resistant consumption.
4. **`account`** (`AccountRepository`, optional on DAL) — Linked external/OAuth provider accounts (`(providerId, accountId)` unique index) ready for OAuth & social plugins.

## Session Storage Separation (ORM + Redis)

Any primary adapter — Native, Drizzle, or Prisma — composes cleanly with `@sea-auth/redis`:

```ts
import { createHybridRedisAdapter } from '@sea-auth/redis';
import { drizzleAdapter } from '@sea-auth/drizzle';

const database = createHybridRedisAdapter(
  drizzleAdapter(db, { provider: 'postgres', schema }),
  redisClient
);
```

Users, linked accounts, and verification tokens remain in your primary relational/document store while high-throughput session validation and revocation execute directly in Redis.
