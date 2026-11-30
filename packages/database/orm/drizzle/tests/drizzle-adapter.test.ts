import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import { describe, expect, it, vi } from 'vitest';
import { drizzle } from 'drizzle-orm/sqlite-proxy';
import { integer, sqliteTable, text, uniqueIndex } from 'drizzle-orm/sqlite-core';
import { boolean as pgBoolean, jsonb, pgTable, timestamp as pgTimestamp, varchar as pgVarchar } from 'drizzle-orm/pg-core';
import { boolean as myBoolean, json as myJson, mysqlTable, timestamp as myTimestamp, varchar as myVarchar } from 'drizzle-orm/mysql-core';
import {
  SeaAuthConfigError,
  SeaAuthDatabaseError,
  type CoreDatabaseAdapter,
} from 'sea-auth';
import { createHybridRedisAdapter, type RedisClientLike } from '@sea-auth/redis';
import { drizzleAdapter, type DrizzleDbLike } from '../src/index';
import { runSharedDalContractSuite } from '../../../../../tests/shared-dal-contract';

// ── Real Drizzle SQLite Schema (Canonical Names) ────────────────────────────
const seaAuthUsers = sqliteTable('sea_auth_users', {
  id: text('id').primaryKey(),
  email: text('email').notNull().unique(),
  emailVerified: integer('email_verified', { mode: 'boolean' }).notNull().default(false),
  name: text('name'),
  passwordHash: text('password_hash'),
  passwordUpdatedAt: integer('password_updated_at', { mode: 'timestamp_ms' }),
  metadata: text('metadata', { mode: 'json' }).$type<Record<string, unknown> | null>(),
  createdAt: integer('created_at', { mode: 'timestamp_ms' }).notNull(),
  updatedAt: integer('updated_at', { mode: 'timestamp_ms' }).notNull(),
});

const seaAuthSessions = sqliteTable('sea_auth_sessions', {
  id: text('id').primaryKey(),
  userId: text('user_id')
    .notNull()
    .references(() => seaAuthUsers.id, { onDelete: 'cascade' }),
  tokenHash: text('token_hash').notNull().unique(),
  expiresAt: integer('expires_at', { mode: 'timestamp_ms' }).notNull(),
  absoluteExpiresAt: integer('absolute_expires_at', { mode: 'timestamp_ms' }).notNull(),
  createdAt: integer('created_at', { mode: 'timestamp_ms' }).notNull(),
  lastActiveAt: integer('last_active_at', { mode: 'timestamp_ms' }).notNull(),
  ipAddress: text('ip_address'),
  userAgent: text('user_agent'),
  device: text('device', { mode: 'json' }).$type<Record<string, unknown> | null>(),
  metadata: text('metadata', { mode: 'json' }).$type<Record<string, unknown> | null>(),
  revokedAt: integer('revoked_at', { mode: 'timestamp_ms' }),
});

const seaAuthAccounts = sqliteTable(
  'sea_auth_accounts',
  {
    id: text('id').primaryKey(),
    userId: text('user_id')
      .notNull()
      .references(() => seaAuthUsers.id, { onDelete: 'cascade' }),
    providerId: text('provider_id').notNull(),
    accountId: text('account_id').notNull(),
    accessToken: text('access_token'),
    refreshToken: text('refresh_token'),
    idToken: text('id_token'),
    accessTokenExpiresAt: integer('access_token_expires_at', { mode: 'timestamp_ms' }),
    refreshTokenExpiresAt: integer('refresh_token_expires_at', { mode: 'timestamp_ms' }),
    scope: text('scope'),
    password: text('password'),
    createdAt: integer('created_at', { mode: 'timestamp_ms' }).notNull(),
    updatedAt: integer('updated_at', { mode: 'timestamp_ms' }).notNull(),
  },
  (t) => [uniqueIndex('idx_acc_provider_account').on(t.providerId, t.accountId)]
);

const seaAuthVerificationTokens = sqliteTable('sea_auth_verification_tokens', {
  id: text('id').primaryKey(),
  userId: text('user_id')
    .notNull()
    .references(() => seaAuthUsers.id, { onDelete: 'cascade' }),
  identifier: text('identifier').notNull(),
  purpose: text('purpose').notNull(),
  tokenHash: text('token_hash').notNull().unique(),
  expiresAt: integer('expires_at', { mode: 'timestamp_ms' }).notNull(),
  createdAt: integer('created_at', { mode: 'timestamp_ms' }).notNull(),
  consumedAt: integer('consumed_at', { mode: 'timestamp_ms' }),
});

function createRealDrizzleSqliteHarness() {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec('PRAGMA foreign_keys = ON;');
  sqlite.exec(`
    CREATE TABLE sea_auth_users (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      email_verified INTEGER NOT NULL DEFAULT 0,
      name TEXT,
      password_hash TEXT,
      password_updated_at INTEGER,
      metadata TEXT,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );
    CREATE TABLE sea_auth_sessions (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES sea_auth_users(id) ON DELETE CASCADE,
      token_hash TEXT NOT NULL UNIQUE,
      expires_at INTEGER NOT NULL,
      absolute_expires_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL,
      last_active_at INTEGER NOT NULL,
      ip_address TEXT,
      user_agent TEXT,
      device TEXT,
      metadata TEXT,
      revoked_at INTEGER
    );
    CREATE TABLE sea_auth_accounts (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES sea_auth_users(id) ON DELETE CASCADE,
      provider_id TEXT NOT NULL,
      account_id TEXT NOT NULL,
      access_token TEXT,
      refresh_token TEXT,
      id_token TEXT,
      access_token_expires_at INTEGER,
      refresh_token_expires_at INTEGER,
      scope TEXT,
      password TEXT,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      UNIQUE(provider_id, account_id)
    );
    CREATE TABLE sea_auth_verification_tokens (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES sea_auth_users(id) ON DELETE CASCADE,
      identifier TEXT NOT NULL,
      purpose TEXT NOT NULL,
      token_hash TEXT NOT NULL UNIQUE,
      expires_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL,
      consumed_at INTEGER
    );
  `);

  const db = drizzle(
    async (sqlStr, params, method) => {
      const bound: SQLInputValue[] = params.map((p) => {
        if (p === undefined || p === null) return null;
        if (p instanceof Date) return p.getTime();
        if (typeof p === 'boolean') return p ? 1 : 0;
        if (typeof p === 'string' || typeof p === 'number' || typeof p === 'bigint') return p;
        return JSON.stringify(p);
      });

      const stmt = sqlite.prepare(sqlStr);
      if (method === 'run') {
        stmt.run(...bound);
        return { rows: [] };
      }
      if (method === 'get') {
        const row = stmt.get(...bound) as Record<string, unknown> | undefined;
        return { rows: row ? Object.values(row) : (undefined as unknown as unknown[]) };
      }
      const rows = stmt.all(...bound) as Record<string, unknown>[];
      return { rows: rows.map((r) => Object.values(r)) };
    },
    {
      schema: {
        users: seaAuthUsers,
        sessions: seaAuthSessions,
        accounts: seaAuthAccounts,
        verificationTokens: seaAuthVerificationTokens,
      },
    }
  );

  return { sqlite, db };
}

// ── 1. Shared DAL Contract Suite on REAL drizzle-orm + REAL node:sqlite ────
let sharedSqlite: DatabaseSync | undefined;

runSharedDalContractSuite({
  suiteName: '@sea-auth/drizzle (real drizzle-orm + real node:sqlite)',
  createAdapter(): CoreDatabaseAdapter {
    const { sqlite, db } = createRealDrizzleSqliteHarness();
    sharedSqlite = sqlite;
    return drizzleAdapter(db, {
      provider: 'sqlite',
      schema: {
        users: seaAuthUsers,
        sessions: seaAuthSessions,
        accounts: seaAuthAccounts,
        verificationTokens: seaAuthVerificationTokens,
      },
    });
  },
  cleanup() {
    sharedSqlite?.close();
    sharedSqlite = undefined;
  },
  expectAccounts: true,
  expectTransactions: true,
});

// ── 2. Custom Table & Custom Field Mapping on REAL drizzle-orm + node:sqlite ─
describe('@sea-auth/drizzle — Custom Table & Field Mapping + Multi-Dialect', () => {
  it('supports fully custom table names and custom column/field mappings on real Drizzle', async () => {
    const appUsers = sqliteTable('custom_members', {
      id: text('member_id').primaryKey(),
      emailAddress: text('email_addr').notNull().unique(),
      isVerified: integer('is_verified', { mode: 'boolean' }).notNull().default(false),
      displayName: text('display_name'),
      passwordHash: text('pw_hash'),
      passwordUpdatedAt: integer('pw_updated_at', { mode: 'timestamp_ms' }),
      metadata: text('meta_json', { mode: 'json' }),
      createdAt: integer('created_at', { mode: 'timestamp_ms' }).notNull(),
      updatedAt: integer('updated_at', { mode: 'timestamp_ms' }).notNull(),
    });

    const authSessions = sqliteTable('custom_sessions', {
      id: text('sid').primaryKey(),
      ownerId: text('owner_id').notNull(),
      hashedToken: text('hashed_token').notNull().unique(),
      expiresAt: integer('expires_at', { mode: 'timestamp_ms' }).notNull(),
      absoluteExpiresAt: integer('abs_expires_at', { mode: 'timestamp_ms' }).notNull(),
      createdAt: integer('created_at', { mode: 'timestamp_ms' }).notNull(),
      lastActiveAt: integer('last_active_at', { mode: 'timestamp_ms' }).notNull(),
      ipAddress: text('ip_addr'),
      userAgent: text('ua'),
      device: text('device_json', { mode: 'json' }),
      metadata: text('meta_json', { mode: 'json' }),
      revokedAt: integer('revoked_at', { mode: 'timestamp_ms' }),
    });

    const authTokens = sqliteTable('custom_tokens', {
      id: text('tid').primaryKey(),
      ownerId: text('owner_id').notNull(),
      identifier: text('identifier').notNull(),
      purpose: text('purpose').notNull(),
      hashedToken: text('hashed_token').notNull().unique(),
      expiresAt: integer('expires_at', { mode: 'timestamp_ms' }).notNull(),
      createdAt: integer('created_at', { mode: 'timestamp_ms' }).notNull(),
      consumedAt: integer('consumed_at', { mode: 'timestamp_ms' }),
    });

    const sqlite = new DatabaseSync(':memory:');
    sqlite.exec(`
      CREATE TABLE custom_members (
        member_id TEXT PRIMARY KEY,
        email_addr TEXT NOT NULL UNIQUE,
        is_verified INTEGER NOT NULL DEFAULT 0,
        display_name TEXT,
        pw_hash TEXT,
        pw_updated_at INTEGER,
        meta_json TEXT,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );
      CREATE TABLE custom_sessions (
        sid TEXT PRIMARY KEY,
        owner_id TEXT NOT NULL,
        hashed_token TEXT NOT NULL UNIQUE,
        expires_at INTEGER NOT NULL,
        abs_expires_at INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        last_active_at INTEGER NOT NULL,
        ip_addr TEXT,
        ua TEXT,
        device_json TEXT,
        meta_json TEXT,
        revoked_at INTEGER
      );
      CREATE TABLE custom_tokens (
        tid TEXT PRIMARY KEY,
        owner_id TEXT NOT NULL,
        identifier TEXT NOT NULL,
        purpose TEXT NOT NULL,
        hashed_token TEXT NOT NULL UNIQUE,
        expires_at INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        consumed_at INTEGER
      );
    `);

    const db = drizzle(async (sqlStr, params, method) => {
      const bound: SQLInputValue[] = params.map((p) => {
        if (p === undefined || p === null) return null;
        if (p instanceof Date) return p.getTime();
        if (typeof p === 'boolean') return p ? 1 : 0;
        if (typeof p === 'string' || typeof p === 'number' || typeof p === 'bigint') return p;
        return JSON.stringify(p);
      });
      const stmt = sqlite.prepare(sqlStr);
      if (method === 'run') {
        stmt.run(...bound);
        return { rows: [] };
      }
      const rows = stmt.all(...bound) as Record<string, unknown>[];
      return { rows: rows.map((r) => Object.values(r)) };
    });

    const adapter = drizzleAdapter(db, {
      provider: 'sqlite',
      tables: {
        user: appUsers,
        session: authSessions,
        verification: authTokens,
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
        verification: {
          userId: 'ownerId',
          tokenHash: 'hashedToken',
        },
      },
    });

    const created = await adapter.users.create({
      id: 'm_1',
      email: 'custom@example.com',
      emailVerified: true,
      name: 'Custom Mapped',
      passwordHash: null,
      passwordUpdatedAt: null,
    });
    expect(created.email).toBe('custom@example.com');
    expect(created.emailVerified).toBe(true);
    expect(created.name).toBe('Custom Mapped');
    expect((await adapter.users.findByEmail('custom@example.com'))?.id).toBe('m_1');

    const now = Date.now();
    await adapter.sessions.create({
      id: 'cs_1',
      userId: 'm_1',
      tokenHash: 'custom_hash_1',
      expiresAt: new Date(now + 60_000),
      absoluteExpiresAt: new Date(now + 120_000),
    });
    expect((await adapter.sessions.findByTokenHash('custom_hash_1'))?.userId).toBe('m_1');

    sqlite.close();
  });

  it('validates PostgreSQL dialect with returning() and nested DrizzleQueryError (23505)', async () => {
    const pgUsers = pgTable('sea_auth_users', {
      id: pgVarchar('id', { length: 128 }).primaryKey(),
      email: pgVarchar('email', { length: 255 }).notNull().unique(),
      emailVerified: pgBoolean('email_verified').notNull().default(false),
      name: pgVarchar('name', { length: 255 }),
      passwordHash: pgVarchar('password_hash', { length: 255 }),
      passwordUpdatedAt: pgTimestamp('password_updated_at'),
      metadata: jsonb('metadata'),
      createdAt: pgTimestamp('created_at').notNull(),
      updatedAt: pgTimestamp('updated_at').notNull(),
    });
    const pgSessions = pgTable('sea_auth_sessions', {
      id: pgVarchar('id', { length: 128 }).primaryKey(),
      userId: pgVarchar('user_id', { length: 128 }).notNull(),
      tokenHash: pgVarchar('token_hash', { length: 255 }).notNull(),
      expiresAt: pgTimestamp('expires_at').notNull(),
      absoluteExpiresAt: pgTimestamp('absolute_expires_at').notNull(),
      createdAt: pgTimestamp('created_at').notNull(),
      lastActiveAt: pgTimestamp('last_active_at').notNull(),
      ipAddress: pgVarchar('ip_address', { length: 64 }),
      userAgent: pgVarchar('user_agent', { length: 512 }),
      device: jsonb('device'),
      metadata: jsonb('metadata'),
      revokedAt: pgTimestamp('revoked_at'),
    });
    const pgVerification = pgTable('sea_auth_verification_tokens', {
      id: pgVarchar('id', { length: 128 }).primaryKey(),
      userId: pgVarchar('user_id', { length: 128 }).notNull(),
      identifier: pgVarchar('identifier', { length: 255 }).notNull(),
      purpose: pgVarchar('purpose', { length: 64 }).notNull(),
      tokenHash: pgVarchar('token_hash', { length: 255 }).notNull(),
      expiresAt: pgTimestamp('expires_at').notNull(),
      createdAt: pgTimestamp('created_at').notNull(),
      consumedAt: pgTimestamp('consumed_at'),
    });

    const pgDb: DrizzleDbLike = {
      select: () => ({ from: () => ({ where: () => ({ limit: async () => [] }) }) }),
      insert: () => ({
        values: (row: Record<string, unknown>) => ({
          returning: async () => {
            if (row['email'] === 'dup@example.com') {
              const pgErr = Object.assign(new Error('duplicate key value violates unique constraint'), {
                code: '23505',
              });
              // Simulate Drizzle v0.33+ DrizzleQueryError wrapping driver error in `cause`
              throw Object.assign(new Error('Failed query: insert into sea_auth_users'), {
                cause: pgErr,
              });
            }
            return [row];
          },
        }),
      }),
      update: () => ({ set: () => ({ where: () => ({ returning: async () => [] }) }) }),
      delete: () => ({ where: () => ({ returning: async () => [] }) }),
      execute: async () => [{ ok: 1 }],
    };

    const adapter = drizzleAdapter(pgDb, {
      provider: 'postgres',
      tables: { user: pgUsers, session: pgSessions, verification: pgVerification },
    });

    expect((await adapter.healthCheck?.())?.ok).toBe(true);
    const created = await adapter.users.create({
      id: 'pg_1',
      email: 'ok@example.com',
      emailVerified: false,
      name: 'PG User',
      passwordHash: null,
      passwordUpdatedAt: null,
    });
    expect(created.id).toBe('pg_1');

    await expect(
      adapter.users.create({
        id: 'pg_2',
        email: 'dup@example.com',
        emailVerified: false,
        name: null,
        passwordHash: null,
        passwordUpdatedAt: null,
      })
    ).rejects.toSatisfy(
      (err: unknown) => err instanceof SeaAuthDatabaseError && err.code === 'DATABASE_CONFLICT'
    );
  });

  it('handles MySQL dialect without RETURNING via affectedRows + read-back and ER_DUP_ENTRY', async () => {
    const myUsers = mysqlTable('sea_auth_users', {
      id: myVarchar('id', { length: 128 }).primaryKey(),
      email: myVarchar('email', { length: 255 }).notNull(),
      emailVerified: myBoolean('email_verified').notNull().default(false),
      name: myVarchar('name', { length: 255 }),
      passwordHash: myVarchar('password_hash', { length: 255 }),
      passwordUpdatedAt: myTimestamp('password_updated_at'),
      metadata: myJson('metadata'),
      createdAt: myTimestamp('created_at').notNull(),
      updatedAt: myTimestamp('updated_at').notNull(),
    });
    const mySessions = mysqlTable('sea_auth_sessions', {
      id: myVarchar('id', { length: 128 }).primaryKey(),
      userId: myVarchar('user_id', { length: 128 }).notNull(),
      tokenHash: myVarchar('token_hash', { length: 255 }).notNull(),
      expiresAt: myTimestamp('expires_at').notNull(),
      absoluteExpiresAt: myTimestamp('absolute_expires_at').notNull(),
      createdAt: myTimestamp('created_at').notNull(),
      lastActiveAt: myTimestamp('last_active_at').notNull(),
      ipAddress: myVarchar('ip_address', { length: 64 }),
      userAgent: myVarchar('user_agent', { length: 512 }),
      device: myJson('device'),
      metadata: myJson('metadata'),
      revokedAt: myTimestamp('revoked_at'),
    });
    const myTokens = mysqlTable('sea_auth_verification_tokens', {
      id: myVarchar('id', { length: 128 }).primaryKey(),
      userId: myVarchar('user_id', { length: 128 }).notNull(),
      identifier: myVarchar('identifier', { length: 255 }).notNull(),
      purpose: myVarchar('purpose', { length: 64 }).notNull(),
      tokenHash: myVarchar('token_hash', { length: 255 }).notNull(),
      expiresAt: myTimestamp('expires_at').notNull(),
      createdAt: myTimestamp('created_at').notNull(),
      consumedAt: myTimestamp('consumed_at'),
    });

    const storedUsers = new Map<string, Record<string, unknown>>();
    let lastInsertedUser: Record<string, unknown> | undefined;
    let tokenConsumed = false;

    const mysqlDb: DrizzleDbLike = {
      select: () => ({
        from: (tbl: unknown) => ({
          where: () => ({
            limit: async () => {
              if (tbl === myUsers) return lastInsertedUser ? [lastInsertedUser] : [];
              return [
                {
                  id: 'mt_1',
                  userId: 'mu_1',
                  identifier: 'my@example.com',
                  purpose: 'email_verification',
                  tokenHash: 'mhash',
                  expiresAt: new Date(Date.now() + 60_000),
                  createdAt: new Date(),
                  consumedAt: new Date(),
                },
              ];
            },
          }),
        }),
      }),
      insert: () => ({
        values: async (row: Record<string, unknown>) => {
          if (storedUsers.has(String(row['email']))) {
            throw Object.assign(new Error('Duplicate entry'), { code: 'ER_DUP_ENTRY', errno: 1062 });
          }
          storedUsers.set(String(row['email']), row);
          lastInsertedUser = row;
          return [{ affectedRows: 1 }];
        },
      }),
      update: () => ({
        set: () => ({
          where: async () => {
            if (tokenConsumed) return [{ affectedRows: 0 }];
            tokenConsumed = true;
            return [{ affectedRows: 1 }];
          },
        }),
      }),
      delete: () => ({
        where: async () => [{ affectedRows: 1 }],
      }),
    };

    const adapter = drizzleAdapter(mysqlDb, {
      provider: 'mysql',
      tables: { user: myUsers, session: mySessions, verification: myTokens },
    });

    const user = await adapter.users.create({
      id: 'mu_1',
      email: 'my@example.com',
      emailVerified: false,
      name: 'MySQL User',
      passwordHash: null,
      passwordUpdatedAt: null,
    });
    expect(user.email).toBe('my@example.com');

    await expect(
      adapter.users.create({
        id: 'mu_2',
        email: 'my@example.com',
        emailVerified: false,
        name: null,
        passwordHash: null,
        passwordUpdatedAt: null,
      })
    ).rejects.toSatisfy(
      (err: unknown) => err instanceof SeaAuthDatabaseError && err.code === 'DATABASE_CONFLICT'
    );

    // Atomic consume: 1st call affectedRows=1, 2nd call affectedRows=0
    const firstConsume = await adapter.verificationTokens.consumeByTokenHash(
      'mhash',
      'email_verification',
      new Date()
    );
    expect(firstConsume?.id).toBe('mt_1');
    const secondConsume = await adapter.verificationTokens.consumeByTokenHash(
      'mhash',
      'email_verification',
      new Date()
    );
    expect(secondConsume).toBeNull();
  });

  it('rejects missing tables/columns at init, refuses silent TX fallback, and supports Redis session separation', async () => {
    const { sqlite, db } = createRealDrizzleSqliteHarness();

    // Missing mapped field must fail eagerly at initialization
    expect(() =>
      drizzleAdapter(db, {
        provider: 'sqlite',
        tables: {
          user: seaAuthUsers,
          session: seaAuthSessions,
          verification: seaAuthVerificationTokens,
        },
        fields: {
          user: { email: 'nonExistentColumn' },
        },
      })
    ).toThrow(SeaAuthConfigError);

    // Synchronous better-sqlite3 transaction callback error must normalize to DATABASE_TRANSACTION_FAILED
    const syncOnlyDb: DrizzleDbLike = {
      select: () => ({ from: () => ({ where: () => ({ limit: async () => [] }) }) }),
      insert: () => ({ values: async () => [] }),
      update: () => ({ set: () => ({ where: async () => [] }) }),
      delete: () => ({ where: async () => [] }),
      transaction: () => {
        throw new Error('Transaction function cannot return a promise');
      },
    };
    const syncAdapter = drizzleAdapter(syncOnlyDb, {
      provider: 'sqlite',
      tables: {
        user: seaAuthUsers,
        session: seaAuthSessions,
        verification: seaAuthVerificationTokens,
      },
    });
    await expect(syncAdapter.transaction!(async () => 'ok')).rejects.toSatisfy(
      (err: unknown) =>
        err instanceof SeaAuthDatabaseError && err.code === 'DATABASE_TRANSACTION_FAILED'
    );

    // Shared pool lifecycle: disconnect() must NOT fail or close host pool unless onDisconnect provided
    const onDisconnect = vi.fn();
    const primary = drizzleAdapter(db, {
      provider: 'sqlite',
      tables: {
        user: seaAuthUsers,
        session: seaAuthSessions,
        account: seaAuthAccounts,
        verification: seaAuthVerificationTokens,
      },
      onDisconnect,
    });

    // Hybrid Redis Session Separation (Drizzle for users/accounts/tokens, Redis for sessions)
    const kv = new Map<string, string>();
    const sets = new Map<string, Set<string>>();
    const redisClient: RedisClientLike = {
      get: async (k) => kv.get(k) ?? null,
      set: async (k, v) => {
        kv.set(k, v);
        return 'OK';
      },
      del: async (...keys) => {
        let n = 0;
        for (const k of keys) {
          if (kv.delete(k) || sets.delete(k)) n += 1;
        }
        return n;
      },
      sadd: async (k, ...members) => {
        const s = sets.get(k) ?? new Set<string>();
        for (const m of members) s.add(m);
        sets.set(k, s);
        return members.length;
      },
      srem: async (k, ...members) => {
        const s = sets.get(k);
        if (!s) return 0;
        let n = 0;
        for (const m of members) if (s.delete(m)) n += 1;
        return n;
      },
      smembers: async (k) => [...(sets.get(k) ?? [])],
      incr: async () => 1,
      ttl: async () => 60,
      expire: async () => 1,
      ping: async () => 'PONG',
    };

    const hybrid = createHybridRedisAdapter(primary, redisClient);

    await hybrid.users.create({
      id: 'hyb_u1',
      email: 'hybrid@example.com',
      emailVerified: true,
      name: 'Hybrid Drizzle+Redis',
      passwordHash: null,
      passwordUpdatedAt: null,
    });
    await hybrid.accounts!.create({
      id: 'hyb_a1',
      userId: 'hyb_u1',
      providerId: 'google',
      accountId: 'g_42',
    });
    const ses = await hybrid.sessions.create({
      id: 'hyb_s1',
      userId: 'hyb_u1',
      tokenHash: 'hyb_hash_1',
      expiresAt: new Date(Date.now() + 60_000),
      absoluteExpiresAt: new Date(Date.now() + 120_000),
    });

    // User & Account stored in Drizzle SQLite; Session stored in Redis (not Drizzle SQLite!)
    expect((await primary.users.findById('hyb_u1'))?.email).toBe('hybrid@example.com');
    expect((await hybrid.accounts!.findByProviderAccount('google', 'g_42'))?.id).toBe('hyb_a1');
    expect((await hybrid.sessions.findByTokenHash('hyb_hash_1'))?.id).toBe(ses.id);
    expect(await primary.sessions.findById('hyb_s1')).toBeNull();

    await primary.disconnect?.();
    expect(onDisconnect).toHaveBeenCalledTimes(1);
    sqlite.close();
  });
});
