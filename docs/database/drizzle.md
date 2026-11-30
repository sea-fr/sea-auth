# Drizzle ORM Integration (`@sea-auth/drizzle`)

`@sea-auth/drizzle` integrates Sea Auth directly into your existing Drizzle ORM instance (`drizzle-orm >= 0.30.0`) across **PostgreSQL**, **MySQL**, and **SQLite** without introducing any ORM dependency into `sea-auth` Core.

## Installation

```bash
npm install sea-auth @sea-auth/drizzle drizzle-orm
npm install -D drizzle-kit
```

## 1. Generate or Merge Drizzle Schema

Generate merge-safe Drizzle tables using the Sea Auth CLI (or programmatic API):

```bash
npx sea-auth generate --orm drizzle --provider postgres --out src/db/auth-schema.ts
```

Or programmatically:

```ts
import { generateDrizzleSchema } from '@sea-auth/drizzle';

const { code } = generateDrizzleSchema({
  provider: 'postgres', // 'postgres' | 'mysql' | 'sqlite'
  tablePrefix: 'sea_auth_',
});
```

## 2. Configure the Adapter

### PostgreSQL (`node-postgres` / `postgres.js` / Neon)

```ts
import { drizzle } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import { SeaAuth } from 'sea-auth';
import { drizzleAdapter } from '@sea-auth/drizzle';
import * as authSchema from './db/auth-schema';

const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const db = drizzle(pool, { schema: authSchema });

export const auth = new SeaAuth({
  secret: process.env.SEA_AUTH_SECRET!,
  database: drizzleAdapter(db, {
    provider: 'postgres',
    schema: authSchema,
  }),
});
```

### MySQL (`mysql2`)

```ts
import { drizzle } from 'drizzle-orm/mysql2';
import mysql from 'mysql2/promise';
import { SeaAuth } from 'sea-auth';
import { drizzleAdapter } from '@sea-auth/drizzle';
import * as authSchema from './db/auth-schema';

const pool = mysql.createPool(process.env.DATABASE_URL!);
const db = drizzle(pool, { schema: authSchema, mode: 'default' });

export const auth = new SeaAuth({
  secret: process.env.SEA_AUTH_SECRET!,
  database: drizzleAdapter(db, {
    provider: 'mysql',
    schema: authSchema,
  }),
});
```

### SQLite (`libsql` / `sqlite-proxy` / `better-sqlite3`)

```ts
import { drizzle } from 'drizzle-orm/libsql';
import { createClient } from '@libsql/client';
import { SeaAuth } from 'sea-auth';
import { drizzleAdapter } from '@sea-auth/drizzle';
import * as authSchema from './db/auth-schema';

const client = createClient({ url: process.env.DATABASE_URL! });
const db = drizzle(client, { schema: authSchema });

export const auth = new SeaAuth({
  secret: process.env.SEA_AUTH_SECRET!,
  database: drizzleAdapter(db, {
    provider: 'sqlite',
    schema: authSchema,
  }),
});
```

## 3. Custom Table & Field Mapping

Reuse existing application tables without renaming columns:

```ts
const database = drizzleAdapter(db, {
  provider: 'postgres',
  tables: {
    user: appUsers,
    session: authSessions,
    account: linkedAccounts,
    verification: authTokens,
  },
  fields: {
    user: {
      email: 'emailAddress',
      emailVerified: 'isVerified',
      name: 'displayName',
    },
    session: {
      userId: 'ownerId',
      tokenHash: 'hashedToken',
    },
  },
});
```

All table references and mapped columns are validated eagerly when `drizzleAdapter()` is created.

## 4. Migrations with Drizzle Kit

Sea Auth does **not** compete with Drizzle Kit. Run your normal Drizzle migration workflow:

```bash
npx drizzle-kit generate
npx drizzle-kit migrate
```

## Troubleshooting

- **Missing column error at startup**: Verify that every mapped field in `fields` matches the TypeScript property key on your Drizzle `pgTable`/`mysqlTable`/`sqliteTable` definition (not just the SQL column name).
- **Synchronous SQLite transactions**: `better-sqlite3` rejects `async` callbacks inside `db.transaction()`. `@sea-auth/drizzle` detects this and throws a clear `DATABASE_TRANSACTION_FAILED` error instead of silently running without a transaction. Use an async driver (`@libsql/client`, `drizzle-orm/sqlite-proxy`) when async transactional operations are required.
- **Connection pool ownership**: Calling `adapter.disconnect()` will **not** close your application's Drizzle connection pool unless you explicitly pass an `onDisconnect` hook.
