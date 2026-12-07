---
title: "Prisma ORM Integration"
slug: "prisma-orm"
category: "ORM Integrations"
version: "0.1.0"
canonical_url: "https://sea-auth.pages.dev/docs/prisma-orm"
markdown_url: "https://sea-auth.pages.dev/docs/prisma-orm.md"
topic_bundle: "https://sea-auth.pages.dev/llms-db.txt"
api_index: "https://sea-auth.pages.dev/api-index.json"
package: "@sea-auth/prisma"
estimated_tokens: 1159
---
# Prisma ORM Integration

> Connect Sea Auth to your existing PrismaClient across PostgreSQL, MySQL, SQLite, and MongoDB with Prisma Migrate ownership.

- **Canonical URL**: https://sea-auth.pages.dev/docs/prisma-orm
- **Markdown URL**: https://sea-auth.pages.dev/docs/prisma-orm.md
- **Topic Bundle**: https://sea-auth.pages.dev/llms-db.txt
- **Category**: ORM Integrations
- **Package**: `@sea-auth/prisma`
- **Package Contract**: https://sea-auth.pages.dev/packages/prisma.md

## Installation & Merge-Safe Schema Generation

```bash
// File: Terminal
npm install sea-auth @sea-auth/prisma @prisma/client
npx sea-auth generate --orm prisma --provider postgres --out prisma/schema.prisma
npx prisma migrate dev --name add_sea_auth
```

Supported Prisma providers include postgres, mysql, sqlite, and mongodb (with `@id @map("_id")` generation). Prisma v5 and v6 are supported via peerDependency `@prisma/client >=5.0.0 <7.0.0`.

## Adapter Initialization & Transactions

```ts
// File: src/auth.ts
import { PrismaClient } from '@prisma/client';
import { SeaAuth } from 'sea-auth';
import { prismaAdapter } from '@sea-auth/prisma';

const prisma = new PrismaClient();

export const auth = SeaAuth({
  secret: process.env.SEA_AUTH_SECRET!,
  database: prismaAdapter(prisma, {
    provider: 'postgresql', // 'postgresql' | 'mysql' | 'sqlite' | 'mongodb'
  }),
});
```

> **Migration ownership (Prisma Migrate)**: Prisma owns schema evolution via `prisma migrate dev` (SQL) or `prisma db push` (MongoDB). Interactive `$transaction` is used automatically for atomic operations.

## Verified Exports & Anti-Hallucination Guardrails

- ONLY import symbols that appear in the Verified Exports list or in https://sea-auth.pages.dev/api-index.json.
- NEVER use subpath imports such as "sea-auth/client", "sea-auth/react", or "sea-auth/adapters/*"; every Sea Auth package exports exclusively from its package root (".").
- NEVER mix Better Auth (`betterAuth()`, `auth.api.getSession`), NextAuth (`NextAuth()`), or Lucia (`new Lucia()`) APIs into Sea Auth code.
- For this topic, install and import directly from `@sea-auth/prisma` (v0.1.0).
- Verified symbols for this page: `executePrismaTransaction`, `generatePrismaSchema`, `getPrismaDelegate`, `getPrismaProviderCapabilities`, `isPrismaDelegate`, `isPrismaNotFoundError`, `isPrismaTransactionError`, `isPrismaUniqueConstraintError`, `mergePrismaSchema`, `prismaAdapter`, `resolvePrismaMapping`, `validatePrismaSchemaSyntax` (+1 more in /api-index.json).
- Import `drizzleAdapter` from `@sea-auth/drizzle` and `prismaAdapter` from `@sea-auth/prisma` (NOT from `sea-auth`).

### Verified Runtime Exports from `@sea-auth/prisma@0.1.0` (extracted from `.d.ts`)

| Symbol | Kind | Signature |
| --- | --- | --- |
| `executePrismaTransaction` | `function` | `function executePrismaTransaction<T>(prisma: PrismaClientLike, provider: PrismaProvider, createTxAdapter: (txClient: PrismaClientLike) => CoreDatabaseAdapter, fn: (tx: CoreDatabaseAdapter) => Promise<T>, txOptions?: { r…` |
| `generatePrismaSchema` | `unknown` | `export generatePrismaSchema` |
| `getPrismaDelegate` | `function` | `function getPrismaDelegate(client: PrismaClientLike, delegateName: string, modelRole: string): PrismaModelDelegateLike` |
| `getPrismaProviderCapabilities` | `function` | `function getPrismaProviderCapabilities(provider: PrismaProvider): PrismaProviderCapabilities` |
| `isPrismaDelegate` | `function` | `function isPrismaDelegate(value: unknown): value is PrismaModelDelegateLike` |
| `isPrismaNotFoundError` | `function` | `function isPrismaNotFoundError(err: unknown): boolean` |
| `isPrismaTransactionError` | `function` | `function isPrismaTransactionError(err: unknown): boolean` |
| `isPrismaUniqueConstraintError` | `function` | `function isPrismaUniqueConstraintError(err: unknown): boolean` |
| `mergePrismaSchema` | `unknown` | `export mergePrismaSchema` |
| `prismaAdapter` | `function` | `function prismaAdapter(prisma: PrismaClientLike, options: PrismaAdapterOptions): PrismaDatabaseAdapter` |
| `resolvePrismaMapping` | `function` | `function resolvePrismaMapping(client: PrismaClientLike, options: PrismaAdapterOptions): ResolvedPrismaMapping` |
| `validatePrismaSchemaSyntax` | `unknown` | `export validatePrismaSchemaSyntax` |
| `wrapPrismaError` | `function` | `function wrapPrismaError(err: unknown, provider: PrismaProvider, context: string): never` |
