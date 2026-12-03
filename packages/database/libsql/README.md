# `@sea-auth/libsql`

Official **Turso / libSQL** database adapter for [Sea Auth](https://github.com/sea-fr/sea-auth) supporting HTTP (`libsql://` / `https://`), WebSocket (`ws://` / `wss://`), local SQLite files, and Turso embedded replicas.

## Installation

```bash
npm install sea-auth @sea-auth/libsql @libsql/client
```

## Quick Start

```ts
import { createClient } from '@libsql/client';
import { SeaAuth } from 'sea-auth';
import { createLibSqlAdapter } from '@sea-auth/libsql';

const client = createClient({
  url: process.env.TURSO_DATABASE_URL!,
  authToken: process.env.TURSO_AUTH_TOKEN!,
});

export const auth = SeaAuth({
  secret: process.env.SEA_AUTH_SECRET!,
  database: createLibSqlAdapter(client, { autoMigrate: true }),
});

await auth.init();
```

## Features

- Works in Node.js, Cloudflare Workers, Vercel Edge, Deno, and Bun via `@libsql/client/web` or `@libsql/client`.
- Parameterized `?` SQL queries and `PRAGMA foreign_keys = ON` cascading cleanup.
- Interactive write transactions (`client.transaction('write')`) with automatic `commit()` / `rollback()` / `close()`.
- Embedded replica synchronization via `adapter.sync()` when using `syncUrl`.
- Built-in `SqlMigrationRunner` (`adapter.migrations.up()`, `down()`, `status()`).
