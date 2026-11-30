# @sea-auth/prisma

Official Prisma ORM (v5 & v6) database adapter for **Sea Auth**.

Reuses your application's existing `PrismaClient` instance across **PostgreSQL**, **MySQL**, **SQLite**, and **MongoDB** while keeping `sea-auth` Core completely independent of Prisma.

## Installation

```bash
npm install sea-auth @sea-auth/prisma @prisma/client
npm install -D prisma
```

## Quick Start (PostgreSQL / MySQL / SQLite / MongoDB)

```ts
import { PrismaClient } from '@prisma/client';
import { createSeaAuth } from 'sea-auth';
import { prismaAdapter } from '@sea-auth/prisma';

const prisma = new PrismaClient();

export const auth = createSeaAuth({
  secret: process.env.SEA_AUTH_SECRET!,
  database: prismaAdapter(prisma, {
    provider: 'postgres', // 'postgres' | 'mysql' | 'sqlite' | 'mongodb'
  }),
});
```

## Custom Models & Field Mapping

Integrate into an existing `schema.prisma` without renaming your models or columns:

```ts
const database = prismaAdapter(prisma, {
  provider: 'postgres',
  models: {
    user: 'appUser',
    session: 'authSession',
    account: 'linkedAccount',
    verification: 'authToken',
  },
  fields: {
    user: {
      email: 'emailAddress',
      emailVerified: 'isVerified',
    },
    session: {
      tokenHash: 'hashedToken',
    },
  },
});
```

All model delegates and field mappings are validated eagerly at adapter initialization.

## Schema Generation & Migrations

Generate merge-safe Prisma models via CLI or API:

```bash
npx sea-auth generate --orm prisma --provider postgres --out prisma/schema.prisma
```

- **PostgreSQL, MySQL, SQLite**: Manage migrations with `npx prisma migrate dev` and `npx prisma generate`.
- **MongoDB**: Manage indexes and schema sync with `npx prisma db push` and `npx prisma generate`. Interactive `$transaction` on MongoDB requires a replica set.

## Lifecycle Ownership

By default (`manageLifecycle: false`), `@sea-auth/prisma` does **not** disconnect your shared `PrismaClient` when `adapter.disconnect()` is called. Pass `manageLifecycle: true` if Sea Auth owns the client exclusively.
