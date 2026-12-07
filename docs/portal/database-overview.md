---
title: "Database Abstraction Layer"
slug: "database-overview"
category: "Database"
version: "0.1.0"
canonical_url: "https://sea-auth.pages.dev/docs/database-overview"
markdown_url: "https://sea-auth.pages.dev/docs/database-overview.md"
topic_bundle: "https://sea-auth.pages.dev/llms-db.txt"
api_index: "https://sea-auth.pages.dev/api-index.json"
package: "@sea-auth/adapters"
estimated_tokens: 1806
---
# Database Abstraction Layer

> Use Sea Auth with native database drivers, Drizzle ORM, or Prisma ORM through a single consistent CoreDatabaseAdapter contract.

- **Canonical URL**: https://sea-auth.pages.dev/docs/database-overview
- **Markdown URL**: https://sea-auth.pages.dev/docs/database-overview.md
- **Topic Bundle**: https://sea-auth.pages.dev/llms-db.txt
- **Category**: Database
- **Package**: `@sea-auth/adapters`
- **Package Contract**: https://sea-auth.pages.dev/packages/adapters.md

## Three Supported Database Approaches

Sea Auth separates persistence from authentication through CoreDatabaseAdapter. Choose the access pattern that matches your application without changing a single line of auth logic:

| Approach | Packages | Supported Engines |
| --- | --- | --- |
| Native Drivers | @sea-auth/{postgres,mysql,sqlite,mongodb,redis} | PostgreSQL, MySQL/MariaDB, SQLite, MongoDB, Redis |
| Edge & Serverless | @sea-auth/{d1,libsql,upstash} | Cloudflare D1, Turso / libSQL, Upstash Redis HTTP REST |
| Drizzle ORM | @sea-auth/drizzle | PostgreSQL, MySQL, SQLite |
| Prisma ORM (v5 / v6) | @sea-auth/prisma | PostgreSQL, MySQL, SQLite, MongoDB |

## Canonical Schema Tables

- sea_auth_users: primary user record, normalized email uniqueness, Argon2id password hash, verification state, JSON metadata.
- sea_auth_sessions: SHA-256 token hash, sliding & absolute expiration, IP/user-agent/device metadata.
- sea_auth_verification_tokens: single-use hashed email verification and password reset tokens.
- sea_auth_accounts: linked OAuth / external provider accounts (optional repository used by @sea-auth/oauth).

## Verified Exports & Anti-Hallucination Guardrails

- ONLY import symbols that appear in the Verified Exports list or in https://sea-auth.pages.dev/api-index.json.
- NEVER use subpath imports such as "sea-auth/client", "sea-auth/react", or "sea-auth/adapters/*"; every Sea Auth package exports exclusively from its package root (".").
- NEVER mix Better Auth (`betterAuth()`, `auth.api.getSession`), NextAuth (`NextAuth()`), or Lucia (`new Lucia()`) APIs into Sea Auth code.
- For this topic, install and import directly from `@sea-auth/adapters` (v0.1.0).
- Verified symbols for this page: `ACCOUNT_DEFAULT_FIELDS`, `assertSafeSqlIdentifier`, `assertStrictString`, `CORE_TABLES`, `generateCoreSqlMigrations`, `generateCreateTableSql`, `generateDrizzleSchema`, `generateMigrationsTableSql`, `generatePrismaSchema`, `mapCanonicalToExternal`, `mapExternalToAccount`, `mapExternalToSession` (+20 more in /api-index.json).

### Verified Runtime Exports from `@sea-auth/adapters@0.1.0` (extracted from `.d.ts`)

| Symbol | Kind | Signature |
| --- | --- | --- |
| `ACCOUNT_DEFAULT_FIELDS` | `const` | `const ACCOUNT_DEFAULT_FIELDS: FieldMap<AccountFieldKey>` |
| `assertSafeSqlIdentifier` | `function` | `function assertSafeSqlIdentifier(value: string, label: string): string` |
| `assertStrictString` | `function` | `function assertStrictString(value: unknown, fieldName: string): string` |
| `CORE_TABLES` | `const` | `const CORE_TABLES: readonly SchemaTableDefinition[]` |
| `generateCoreSqlMigrations` | `function` | `function generateCoreSqlMigrations(dialect: SqlDialect, options?: TableNameOptions, extraTables?: readonly SchemaTableDefinition[]): readonly MigrationDefinition[]` |
| `generateCreateTableSql` | `function` | `function generateCreateTableSql(dialect: SqlDialect, table: SchemaTableDefinition, tables: ResolvedTableNames): readonly string[]` |
| `generateDrizzleSchema` | `function` | `function generateDrizzleSchema(options: DrizzleSchemaGeneratorOptions): GeneratedSchemaResult` |
| `generateMigrationsTableSql` | `function` | `function generateMigrationsTableSql(dialect: SqlDialect, tables: ResolvedTableNames): string` |
| `generatePrismaSchema` | `function` | `function generatePrismaSchema(options: PrismaSchemaGeneratorOptions): GeneratedPrismaSchemaResult` |
| `mapCanonicalToExternal` | `function` | `function mapCanonicalToExternal<TKeys extends string>(values: Partial<Record<TKeys, unknown>>, fieldMap: FieldMap<TKeys>): Record<string, unknown>` |
| `mapExternalToAccount` | `function` | `function mapExternalToAccount(raw: Readonly<Record<string, unknown>>, fields: FieldMap<AccountFieldKey>): AccountRecord` |
| `mapExternalToSession` | `function` | `function mapExternalToSession(raw: Readonly<Record<string, unknown>>, fields: FieldMap<SessionFieldKey>): SessionRecord` |
| `mapExternalToUser` | `function` | `function mapExternalToUser(raw: Readonly<Record<string, unknown>>, fields: FieldMap<UserFieldKey>): UserRecord` |
| `mapExternalToVerification` | `function` | `function mapExternalToVerification(raw: Readonly<Record<string, unknown>>, fields: FieldMap<VerificationFieldKey>): VerificationTokenRecord` |
| `mapSessionRow` | `function` | `function mapSessionRow(row: Readonly<Record<string, unknown>>): SessionRecord` |
| `mapUserRow` | `function` | `function mapUserRow(row: Readonly<Record<string, unknown>>): UserRecord` |
| `mapVerificationTokenRow` | `function` | `function mapVerificationTokenRow(row: Readonly<Record<string, unknown>>): VerificationTokenRecord` |
| `mergeDrizzleSchema` | `function` | `function mergeDrizzleSchema(existingSource: string, options: SchemaMergeOptions): GeneratedSchemaResult` |
| `mergePrismaSchema` | `function` | `function mergePrismaSchema(existingSource: string, options: PrismaSchemaMergeOptions): GeneratedPrismaSchemaResult` |
| `parseJsonColumn` | `function` | `function parseJsonColumn<T>(value: unknown): T \| null` |
| `resolveAllFieldMaps` | `function` | `function resolveAllFieldMaps(options?: OrmFieldMappingOptions): ResolvedOrmFieldMaps` |
| `resolveModelFieldMap` | `function` | `function resolveModelFieldMap<TKeys extends string>(modelName: string, defaults: FieldMap<TKeys>, overrides?: Partial<Record<TKeys, string>>): FieldMap<TKeys>` |
| `resolveTableNames` | `function` | `function resolveTableNames(options?: TableNameOptions): ResolvedTableNames` |
| `serializeJsonColumn` | `function` | `function serializeJsonColumn(value: unknown): string \| null` |
| `SESSION_DEFAULT_FIELDS` | `const` | `const SESSION_DEFAULT_FIELDS: FieldMap<SessionFieldKey>` |
| `SqlMigrationRunner` | `class` | `class SqlMigrationRunner` |
| `toBoolean` | `function` | `function toBoolean(value: unknown): boolean` |
| `toDate` | `function` | `function toDate(value: unknown): Date` |
| `toNullableDate` | `function` | `function toNullableDate(value: unknown): Date \| null` |
| `USER_DEFAULT_FIELDS` | `const` | `const USER_DEFAULT_FIELDS: FieldMap<UserFieldKey>` |
| `validatePrismaSchemaSyntax` | `function` | `function validatePrismaSchemaSyntax(schema: string): { readonly valid: boolean; readonly errors: readonly string[]; }` |
| `VERIFICATION_DEFAULT_FIELDS` | `const` | `const VERIFICATION_DEFAULT_FIELDS: FieldMap<VerificationFieldKey>` |
