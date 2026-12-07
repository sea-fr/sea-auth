---
title: "Drizzle ORM Integration"
slug: "drizzle-orm"
category: "ORM Integrations"
version: "0.1.0"
canonical_url: "https://sea-auth.pages.dev/docs/drizzle-orm"
markdown_url: "https://sea-auth.pages.dev/docs/drizzle-orm.md"
topic_bundle: "https://sea-auth.pages.dev/llms-db.txt"
api_index: "https://sea-auth.pages.dev/api-index.json"
package: "@sea-auth/drizzle"
estimated_tokens: 1063
---
# Drizzle ORM Integration

> Reuse your existing Drizzle db instance with PostgreSQL, MySQL, or SQLite, custom table/field mapping, native transactions, and Drizzle Kit migrations.

- **Canonical URL**: https://sea-auth.pages.dev/docs/drizzle-orm
- **Markdown URL**: https://sea-auth.pages.dev/docs/drizzle-orm.md
- **Topic Bundle**: https://sea-auth.pages.dev/llms-db.txt
- **Category**: ORM Integrations
- **Package**: `@sea-auth/drizzle`
- **Package Contract**: https://sea-auth.pages.dev/packages/drizzle.md

## Installation & Schema Generation

```bash
// File: Terminal
npm install sea-auth @sea-auth/drizzle drizzle-orm
npx sea-auth generate --orm drizzle --provider postgres --out src/db/auth-schema.ts
```

The CLI merge-safely appends missing Sea Auth tables into an existing Drizzle schema file without overwriting your application tables.

## Adapter Initialization & Custom Table Mapping

```ts
// File: src/auth.ts
import { SeaAuth } from 'sea-auth';
import { drizzleAdapter } from '@sea-auth/drizzle';
import { db } from './db';
import { users, sessions, verificationTokens, accounts } from './db/auth-schema';

export const auth = SeaAuth({
  secret: process.env.SEA_AUTH_SECRET!,
  database: drizzleAdapter(db, {
    provider: 'pg', // 'pg' | 'mysql' | 'sqlite'
    schema: {
      users,
      sessions,
      verificationTokens,
      accounts,
    },
  }),
});
```

> **Migration ownership (Drizzle Kit)**: When using @sea-auth/drizzle, Drizzle Kit owns all database migrations (`drizzle-kit generate` / `drizzle-kit migrate`). Do not run Sea Auth native SQL migrations against Drizzle-managed tables.

## Verified Exports & Anti-Hallucination Guardrails

- ONLY import symbols that appear in the Verified Exports list or in https://sea-auth.pages.dev/api-index.json.
- NEVER use subpath imports such as "sea-auth/client", "sea-auth/react", or "sea-auth/adapters/*"; every Sea Auth package exports exclusively from its package root (".").
- NEVER mix Better Auth (`betterAuth()`, `auth.api.getSession`), NextAuth (`NextAuth()`), or Lucia (`new Lucia()`) APIs into Sea Auth code.
- For this topic, install and import directly from `@sea-auth/drizzle` (v0.1.0).
- Verified symbols for this page: `drizzleAdapter`, `executeDrizzleTransaction`, `generateDrizzleSchema`, `getDrizzleColumn`, `getDrizzleDialectCapabilities`, `isDrizzleUniqueConstraintError`, `mergeDrizzleSchema`, `resolveDrizzleMapping`, `wrapDrizzleError`.
- Import `drizzleAdapter` from `@sea-auth/drizzle` and `prismaAdapter` from `@sea-auth/prisma` (NOT from `sea-auth`).

### Verified Runtime Exports from `@sea-auth/drizzle@0.1.0` (extracted from `.d.ts`)

| Symbol | Kind | Signature |
| --- | --- | --- |
| `drizzleAdapter` | `function` | `function drizzleAdapter<TDb extends DrizzleDbLike, TSchema extends Record<string, unknown> = Record<string, unknown>, TUser extends DrizzleTableLike = DrizzleTableLike, TSession extends DrizzleTableLike = DrizzleTableLi…` |
| `executeDrizzleTransaction` | `function` | `function executeDrizzleTransaction<T>(db: DrizzleDbLike, provider: DrizzleProvider, createTxAdapter: (txDb: DrizzleDbLike) => CoreDatabaseAdapter, fn: (tx: CoreDatabaseAdapter) => Promise<T>): Promise<T>` |
| `generateDrizzleSchema` | `unknown` | `export generateDrizzleSchema` |
| `getDrizzleColumn` | `function` | `function getDrizzleColumn(table: DrizzleTableLike, fieldName: string, modelName: string): Column` |
| `getDrizzleDialectCapabilities` | `function` | `function getDrizzleDialectCapabilities(provider: DrizzleProvider): DrizzleDialectCapabilities` |
| `isDrizzleUniqueConstraintError` | `function` | `function isDrizzleUniqueConstraintError(err: unknown, provider: DrizzleProvider): boolean` |
| `mergeDrizzleSchema` | `unknown` | `export mergeDrizzleSchema` |
| `resolveDrizzleMapping` | `function` | `function resolveDrizzleMapping(options: DrizzleAdapterOptions): ResolvedDrizzleMapping` |
| `wrapDrizzleError` | `function` | `function wrapDrizzleError(err: unknown, provider: DrizzleProvider, context: string): never` |
