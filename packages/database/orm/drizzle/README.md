# `@sea-auth/drizzle`

Official Drizzle ORM adapter for **Sea Auth** supporting **PostgreSQL**, **MySQL**, and **SQLite** while reusing your application's existing Drizzle database instance.

## Installation

```bash
npm install sea-auth @sea-auth/drizzle drizzle-orm
```

## Quick Start (PostgreSQL)

```ts
import { SeaAuth } from 'sea-auth';
import { drizzleAdapter } from '@sea-auth/drizzle';
import { db } from './db';
import * as schema from './db/schema';

export const auth = SeaAuth({
  database: drizzleAdapter(db, {
    provider: 'postgres',
    schema,
  }),
  emailAndPassword: { enabled: true },
});
```

## Custom Table & Field Mapping

```ts
const auth = SeaAuth({
  database: drizzleAdapter(db, {
    provider: 'postgres',
    tables: {
      user: schema.appUsers,
      session: schema.authSessions,
      account: schema.authAccounts,
      verification: schema.authVerifications,
    },
    fields: {
      user: { email: 'emailAddress', emailVerified: 'isVerified' },
      session: { tokenHash: 'hashedToken', userId: 'ownerId' },
    },
  }),
});
```

## Schema Generation & Migrations

Drizzle Kit remains the sole migration owner — Sea Auth never runs a competing migration engine against Drizzle-managed tables.

```bash
npx sea-auth generate --orm drizzle --provider postgres --out src/db/auth-schema.ts
npx drizzle-kit generate
npx drizzle-kit migrate
```
