# Migration Ownership & Schema Generation

Sea Auth enforces **strict migration ownership boundaries** so your authentication layer never fights your ORM's migration tooling.

## Migration Ownership Matrix

| Database Approach | Migration Owner | Standard Workflow |
| --- | --- | --- |
| **Native Drivers** (`@sea-auth/postgres`, `@sea-auth/mysql`, `@sea-auth/sqlite`) | Sea Auth (`SqlMigrationRunner`) | `await adapter.migrations.up()` |
| **Native MongoDB** (`@sea-auth/mongodb`) | Sea Auth (`ensureIndexes()`) | `await adapter.ensureIndexes()` |
| **Drizzle ORM** (`@sea-auth/drizzle`) | **Drizzle Kit** | `npx sea-auth generate --orm drizzle ...` -> `npx drizzle-kit generate && npx drizzle-kit migrate` |
| **Prisma ORM (PostgreSQL, MySQL, SQLite)** (`@sea-auth/prisma`) | **Prisma Migrate** | `npx sea-auth generate --orm prisma ...` -> `npx prisma migrate dev && npx prisma generate` |
| **Prisma ORM (MongoDB)** (`@sea-auth/prisma`) | **Prisma DB Push** | `npx sea-auth generate --orm prisma --provider mongodb ...` -> `npx prisma db push && npx prisma generate` |

## Merge-Safe Schema Generation CLI (`@sea-auth/cli`)

Sea Auth never overwrites your schema file without explicit confirmation.

```bash
# 1. Generate or safely append Drizzle schema (default: --mode safe-append)
npx sea-auth generate --orm drizzle --provider postgres --out src/db/auth-schema.ts

# 2. Generate or safely append Prisma models to existing schema.prisma
npx sea-auth generate --orm prisma --provider postgres --out prisma/schema.prisma

# 3. Fail immediately on any existing model/table conflict
npx sea-auth generate --orm prisma --provider sqlite --out prisma/schema.prisma --mode strict

# 4. Explicit overwrite (requires BOTH --mode overwrite AND --force)
npx sea-auth generate --orm drizzle --provider sqlite --out src/db/auth-schema.ts --mode overwrite --force
```

### Merge Modes Explained

- **`safe-append` (default)**: Scans existing Drizzle exports or Prisma `model` blocks, preserves any customized definitions untouched, reports skipped/conflicting names, and appends only missing Sea Auth entities.
- **`strict`**: Aborts with `SeaAuthConfigError` if any target table/model already exists in the destination file.
- **`overwrite`**: Refuses to run unless `--force` (`confirmOverwrite: true`) is explicitly provided.
