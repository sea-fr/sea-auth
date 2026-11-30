# Prisma ORM Integration (`@sea-auth/prisma`)

`@sea-auth/prisma` integrates Sea Auth into your existing `PrismaClient` (Prisma v5 & v6) across **PostgreSQL**, **MySQL**, **SQLite**, and **MongoDB** without adding Prisma to `sea-auth` Core.

## Installation

```bash
npm install sea-auth @sea-auth/prisma @prisma/client
npm install -D prisma
```

## 1. Generate or Merge `schema.prisma`

Safely append Sea Auth models into an existing `prisma/schema.prisma` without overwriting your custom models or fields:

```bash
npx sea-auth generate --orm prisma --provider postgres --out prisma/schema.prisma
```

For MongoDB:

```bash
npx sea-auth generate --orm prisma --provider mongodb --out prisma/schema.prisma
```

Then run Prisma's normal workflow:

```bash
# PostgreSQL / MySQL / SQLite
npx prisma migrate dev --name add_sea_auth
npx prisma generate

# MongoDB (Prisma Migrate does not support MongoDB)
npx prisma db push
npx prisma generate
```

## 2. Configure the Adapter

### PostgreSQL, MySQL, SQLite, or MongoDB

```ts
import { PrismaClient } from '@prisma/client';
import { SeaAuth } from 'sea-auth';
import { prismaAdapter } from '@sea-auth/prisma';

const prisma = new PrismaClient();

export const auth = new SeaAuth({
  secret: process.env.SEA_AUTH_SECRET!,
  database: prismaAdapter(prisma, {
    provider: 'postgres', // 'postgres' | 'mysql' | 'sqlite' | 'mongodb'
  }),
});
```

## 3. Custom Models & Field Mapping

Map Sea Auth onto existing Prisma models cleanly:

```ts
const database = prismaAdapter(prisma, {
  provider: 'postgres',
  models: {
    user: 'appUser',          // prisma.appUser
    session: 'authSession',   // prisma.authSession
    account: 'linkedAccount', // prisma.linkedAccount
    verification: 'authToken',// prisma.authToken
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

All model delegates and field mappings are verified immediately when `prismaAdapter()` initializes.

## 4. Provider-Specific Notes

- **SQLite**: Prisma SQLite schemas represent JSON columns as `String?`. `@sea-auth/prisma` automatically serializes and parses `metadata` and `device` JSON fields for `provider: 'sqlite'` while passing native objects on PostgreSQL, MySQL, and MongoDB.
- **MongoDB**: Generated schemas use `@id @map("_id")`. Interactive `$transaction` in MongoDB requires a replica set; `@sea-auth/prisma` normalizes standalone errors into `DATABASE_TRANSACTION_FAILED` with an actionable replica-set hint.
- **Error Mapping**: Prisma `P2002` (unique violation) maps to `DATABASE_CONFLICT`, `P2025` (record not found on update/delete) maps cleanly to `null`/`false`, and `P2034`/`P2028` map to `DATABASE_TRANSACTION_FAILED`.
- **Lifecycle Ownership**: By default (`manageLifecycle: false`), `adapter.disconnect()` does **not** disconnect your shared `PrismaClient`. Pass `manageLifecycle: true` if Sea Auth owns the client exclusively.
