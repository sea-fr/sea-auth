# Custom Schema, Table, Model & Field Mapping

Sea Auth lets you integrate into existing production databases without renaming tables, models, or columns. Both `@sea-auth/drizzle` and `@sea-auth/prisma` validate all mappings eagerly at adapter initialization.

## Canonical Entities & Default Fields

| Model | Default Drizzle Export | Default Prisma Delegate | Canonical Fields |
| --- | --- | --- | --- |
| `user` | `users` | `user` | `id`, `email`, `emailVerified`, `name`, `passwordHash`, `passwordUpdatedAt`, `metadata`, `createdAt`, `updatedAt` |
| `session` | `sessions` | `session` | `id`, `userId`, `tokenHash`, `expiresAt`, `absoluteExpiresAt`, `createdAt`, `lastActiveAt`, `ipAddress`, `userAgent`, `device`, `metadata`, `revokedAt` |
| `account` | `accounts` (optional) | `account` (optional) | `id`, `userId`, `providerId`, `accountId`, `accessToken`, `refreshToken`, `idToken`, `accessTokenExpiresAt`, `refreshTokenExpiresAt`, `scope`, `password`, `createdAt`, `updatedAt` |
| `verification` | `verifications` | `verification` | `id`, `userId`, `identifier`, `purpose`, `tokenHash`, `expiresAt`, `createdAt`, `consumedAt` |

## Mapping Custom Tables & Fields in Drizzle

```ts
import { drizzleAdapter } from '@sea-auth/drizzle';

const database = drizzleAdapter(db, {
  provider: 'postgres',
  tables: {
    user: customMembersTable,
    session: customSessionsTable,
    account: customAccountsTable,
    verification: customTokensTable,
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

## Mapping Custom Models & Fields in Prisma

```ts
import { prismaAdapter } from '@sea-auth/prisma';

const database = prismaAdapter(prisma, {
  provider: 'postgres',
  models: {
    user: 'appUser',
    session: 'authSession',
    account: 'linkedAccount',
    verification: 'authToken',
    twoFactor: 'userTwoFactor', // Custom plugin model validated at init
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

## Eager Validation & Safety Rules

Both adapters call `resolveAllFieldMaps()` at startup and throw `SeaAuthConfigError ('CONFIG_INVALID')` immediately if:

- A mapped identifier is empty, contains whitespace/special characters, or exceeds 63 characters.
- A mapped field attempts prototype pollution (`__proto__`, `constructor`, `prototype`) or Prisma reserved `$` prefixes (`$queryRaw`).
- Two canonical fields on the same model map to the same target column/field.
- A mapped column does not exist on the provided Drizzle table object, or a mapped delegate is missing on `PrismaClient`.

## Plugin-Defined Models

Both `generateDrizzleSchema()` and `generatePrismaSchema()` accept `pluginTables: SchemaTableDefinition[]` and emit deterministic table/model definitions alongside core auth entities so future plugins (OAuth, 2FA, Passkeys, Organizations) integrate seamlessly.
