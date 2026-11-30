# Native Database Drivers

Sea Auth provides first-party native database adapters with zero ORM overhead and built-in SQL schema migrations.

## Supported Packages

- **`@sea-auth/postgres`** — Compatible with `pg` (`Pool`/`Client`), `postgres.js`, Neon serverless, and PGlite via `PostgresClientLike`.
- **`@sea-auth/mysql`** — Compatible with `mysql2/promise` pools and connections via `MysqlPoolLike`.
- **`@sea-auth/sqlite`** — Compatible with Node.js built-in `node:sqlite` (`DatabaseSync`), `better-sqlite3`, and `bun:sqlite`.
- **`@sea-auth/mongodb`** — Compatible with the official `mongodb` Node.js driver (strict primitive input validation prevents NoSQL operator injection).
- **`@sea-auth/redis`** — Provides `createRedisSessionRepository`, `createRedisRateLimitStore`, and `createHybridRedisAdapter` for `ioredis`, `node-redis`, or Upstash Redis.

## Example: Native SQLite (`node:sqlite` / `better-sqlite3`)

```ts
import { DatabaseSync } from 'node:sqlite';
import { SeaAuth } from 'sea-auth';
import { createSqliteAdapter } from '@sea-auth/sqlite';

const db = new DatabaseSync('./auth.sqlite');
const database = createSqliteAdapter(db);
await database.migrations.up();

export const auth = new SeaAuth({
  secret: process.env.SEA_AUTH_SECRET!,
  database,
});
```

## Example: Native PostgreSQL (`pg`)

```ts
import { Pool } from 'pg';
import { SeaAuth } from 'sea-auth';
import { createPostgresAdapter } from '@sea-auth/postgres';

const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const database = createPostgresAdapter(pool, {
  tablePrefix: 'auth_',
});
await database.migrations.up();

export const auth = new SeaAuth({
  secret: process.env.SEA_AUTH_SECRET!,
  database,
});
```

## When to Prefer Native Drivers vs. ORM Adapters

- Choose **Native Drivers** when your project does not use Drizzle or Prisma, or when you want the lowest possible per-query CPU and memory footprint.
- Choose **`@sea-auth/drizzle`** or **`@sea-auth/prisma`** when you want unified schema management, existing ORM relations to your `User` model, and a single connection pool shared with your application queries.
