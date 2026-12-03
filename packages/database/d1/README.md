# `@sea-auth/d1`

Official **Cloudflare D1** database adapter for [Sea Auth](https://github.com/sea-fr/sea-auth).

Built strictly on Web Standard Cloudflare Workers `D1Database` prepared statements (`.prepare().bind().first() / .all() / .run()`) and atomic `.batch()` execution with zero Node.js dependencies.

## Installation

```bash
npm install sea-auth @sea-auth/d1
```

## Quick Start (Cloudflare Workers + Hono)

```ts
import { Hono } from 'hono';
import { SeaAuth } from 'sea-auth';
import { createD1Adapter, type D1DatabaseLike } from '@sea-auth/d1';
import { createHonoAuthHandler, createHonoAuthMiddleware } from '@sea-auth/hono';

type Bindings = {
  DB: D1DatabaseLike;
  SEA_AUTH_SECRET: string;
};

const app = new Hono<{ Bindings: Bindings }>();

app.all('/api/auth/*', async (c) => {
  const auth = SeaAuth({
    secret: c.env.SEA_AUTH_SECRET,
    trustedOrigins: [new URL(c.req.url).origin],
    database: createD1Adapter(c.env.DB),
  });
  return createHonoAuthHandler(auth)(c);
});
```

## Features

- Parameterized SQLite `?` prepared statements immune to SQL injection.
- Single-use atomic `consumeByTokenHash` protection against concurrent verification token replay.
- `SqlMigrationRunner` (`adapter.migrations.up()`, `down()`, `status()`) using D1-compatible SQLite DDL.
- Normalized `SeaAuthDatabaseError('DATABASE_CONFLICT')` mapping for D1 unique constraint errors.
- Atomic `batch()` helper exposed on the adapter (`adapter.batch(...)`) for multi-statement Worker mutations.
