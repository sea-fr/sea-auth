import { describe, expectTypeOf, it } from 'vitest';
import type { PgDatabase } from 'drizzle-orm/pg-core';
import type { MySqlDatabase } from 'drizzle-orm/mysql-core';
import type { SqliteRemoteDatabase } from 'drizzle-orm/sqlite-proxy';
import {
  SeaAuth,
  type AccountRecord,
  type AccountRepository,
  type CoreDatabaseAdapter,
} from 'sea-auth';
import {
  drizzleAdapter,
  type DrizzleDatabaseAdapter,
  type DrizzleDbLike,
} from '@sea-auth/drizzle';
import {
  prismaAdapter,
  type PrismaClientLike,
  type PrismaDatabaseAdapter,
} from '@sea-auth/prisma';

describe('Phase 3.1 Compile-Time Type Safety', () => {
  it('accepts genuine Drizzle PostgreSQL, MySQL, and SQLite database types without casts', () => {
    expectTypeOf<PgDatabase<never, Record<string, unknown>>>().toExtend<DrizzleDbLike>();
    expectTypeOf<MySqlDatabase<never, never, Record<string, unknown>>>().toExtend<DrizzleDbLike>();
    expectTypeOf<SqliteRemoteDatabase<Record<string, unknown>>>().toExtend<DrizzleDbLike>();
  });

  it('infers CoreDatabaseAdapter compatibility for DrizzleDatabaseAdapter and PrismaDatabaseAdapter', () => {
    expectTypeOf<DrizzleDatabaseAdapter>().toExtend<CoreDatabaseAdapter>();
    expectTypeOf<PrismaDatabaseAdapter>().toExtend<CoreDatabaseAdapter>();
    expectTypeOf<DrizzleDatabaseAdapter['accounts']>().toEqualTypeOf<
      AccountRepository | undefined
    >();
    expectTypeOf<PrismaDatabaseAdapter['accounts']>().toEqualTypeOf<
      AccountRepository | undefined
    >();
    expectTypeOf<ReturnType<AccountRepository['findById']>>().toExtend<
      Promise<AccountRecord | null> | AccountRecord | null
    >();
  });

  it('allows passing drizzleAdapter() and prismaAdapter() directly into SeaAuth config', () => {
    type SeaAuthCfg = NonNullable<Parameters<typeof SeaAuth>[0]>;
    type SeaAuthDatabaseOption = NonNullable<SeaAuthCfg['database']>;
    expectTypeOf<ReturnType<typeof drizzleAdapter>>().toExtend<SeaAuthDatabaseOption>();
    expectTypeOf<ReturnType<typeof prismaAdapter>>().toExtend<SeaAuthDatabaseOption>();
    expectTypeOf<Parameters<typeof prismaAdapter>[0]>().toEqualTypeOf<PrismaClientLike>();
  });
});
