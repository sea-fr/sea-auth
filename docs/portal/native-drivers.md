---
title: "Native Database Drivers & Redis"
slug: "native-drivers"
category: "Database"
version: "0.1.0"
canonical_url: "https://sea-auth.pages.dev/docs/native-drivers"
markdown_url: "https://sea-auth.pages.dev/docs/native-drivers.md"
topic_bundle: "https://sea-auth.pages.dev/llms-db.txt"
api_index: "https://sea-auth.pages.dev/api-index.json"
package: "@sea-auth/postgres"
estimated_tokens: 749
---
# Native Database Drivers & Redis

> Configure PostgreSQL, MySQL, SQLite, MongoDB, and Redis hybrid session storage with parameterized queries and transactions.

- **Canonical URL**: https://sea-auth.pages.dev/docs/native-drivers
- **Markdown URL**: https://sea-auth.pages.dev/docs/native-drivers.md
- **Topic Bundle**: https://sea-auth.pages.dev/llms-db.txt
- **Category**: Database
- **Package**: `@sea-auth/postgres`
- **Package Contract**: https://sea-auth.pages.dev/packages/postgres.md

## PostgreSQL & SQLite

```ts
// File: src/db/native.ts
import { Pool } from 'pg';
import { SeaAuth } from 'sea-auth';
import { createPostgresAdapter } from '@sea-auth/postgres';
import { createSqliteAdapter } from '@sea-auth/sqlite';

// PostgreSQL (compatible with pg, Neon, PGlite)
const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const pgAdapter = createPostgresAdapter({ pool });

// SQLite (compatible with Node built-in node:sqlite, better-sqlite3, bun:sqlite)
// const sqliteAdapter = createSqliteAdapter({ db: sqliteInstance });

export const auth = SeaAuth({
  secret: process.env.SEA_AUTH_SECRET!,
  database: pgAdapter,
});
```

## MySQL, MongoDB & Hybrid Redis

```ts
// File: src/db/hybrid-redis.ts
import { createMySqlAdapter } from '@sea-auth/mysql';
import { createMongoAdapter } from '@sea-auth/mongodb';
import { createHybridRedisAdapter, createRedisRateLimitStore } from '@sea-auth/redis';

// Keep durable users/tokens in PostgreSQL/MySQL while storing hot sessions in Redis
const hybridDb = createHybridRedisAdapter({
  primary: pgAdapter,
  redis: redisClient,
});

// Distributed rate limiting across app instances
const rateLimitStore = createRedisRateLimitStore({ redis: redisClient });
```

> **Migration ownership for native SQL drivers**: Use SqlMigrationRunner from @sea-auth/adapters or run `npx sea-auth migrate --dialect postgres --action sql` to export deterministic SQL DDL migrations.

## Verified Exports & Anti-Hallucination Guardrails

- ONLY import symbols that appear in the Verified Exports list or in https://sea-auth.pages.dev/api-index.json.
- NEVER use subpath imports such as "sea-auth/client", "sea-auth/react", or "sea-auth/adapters/*"; every Sea Auth package exports exclusively from its package root (".").
- NEVER mix Better Auth (`betterAuth()`, `auth.api.getSession`), NextAuth (`NextAuth()`), or Lucia (`new Lucia()`) APIs into Sea Auth code.
- For this topic, install and import directly from `@sea-auth/postgres` (v0.1.0).
- Verified symbols for this page: `createPostgresAdapter`.

### Verified Runtime Exports from `@sea-auth/postgres@0.1.0` (extracted from `.d.ts`)

| Symbol | Kind | Signature |
| --- | --- | --- |
| `createPostgresAdapter` | `function` | `function createPostgresAdapter(pool: PgPoolLike, options?: PostgresAdapterOptions): PostgresDatabaseAdapter` |
