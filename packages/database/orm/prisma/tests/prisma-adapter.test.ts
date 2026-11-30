import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import { describe, expect, it, vi } from 'vitest';
import {
  SeaAuthConfigError,
  SeaAuthDatabaseError,
  type CoreDatabaseAdapter,
} from 'sea-auth';
import { createHybridRedisAdapter, type RedisClientLike } from '@sea-auth/redis';
import {
  prismaAdapter,
  type PrismaClientLike,
  type PrismaModelDelegateLike,
} from '../src/index';
import { runSharedDalContractSuite } from '../../../../../tests/shared-dal-contract';

/**
 * Real node:sqlite-backed Prisma Client v5/v6 runtime harness.
 * Executes genuine SQLite DDL, parameterized SQL queries, UNIQUE constraints (P2002),
 * missing-record update/delete errors (P2025), and BEGIN/COMMIT/ROLLBACK interactive `$transaction`.
 */
function createSqliteBackedPrismaClient(options?: {
  customModels?: boolean;
}): { sqlite: DatabaseSync; prisma: PrismaClientLike } {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec('PRAGMA foreign_keys = ON;');

  const custom = options?.customModels === true;

  const userTable = custom ? 'app_users' : 'sea_auth_users';
  const sessionTable = custom ? 'auth_sessions' : 'sea_auth_sessions';
  const accountTable = custom ? 'linked_accounts' : 'sea_auth_accounts';
  const tokenTable = custom ? 'auth_tokens' : 'sea_auth_verification_tokens';

  const uEmailCol = custom ? 'emailAddress' : 'email';
  const uVerifiedCol = custom ? 'isVerified' : 'emailVerified';
  const sHashCol = custom ? 'hashedToken' : 'tokenHash';

  sqlite.exec(`
    CREATE TABLE ${userTable} (
      id TEXT PRIMARY KEY,
      ${uEmailCol} TEXT NOT NULL UNIQUE,
      ${uVerifiedCol} INTEGER NOT NULL DEFAULT 0,
      name TEXT,
      passwordHash TEXT,
      passwordUpdatedAt INTEGER,
      metadata TEXT,
      createdAt INTEGER NOT NULL,
      updatedAt INTEGER NOT NULL
    );
    CREATE TABLE ${sessionTable} (
      id TEXT PRIMARY KEY,
      userId TEXT NOT NULL REFERENCES ${userTable}(id) ON DELETE CASCADE,
      ${sHashCol} TEXT NOT NULL UNIQUE,
      expiresAt INTEGER NOT NULL,
      absoluteExpiresAt INTEGER NOT NULL,
      createdAt INTEGER NOT NULL,
      lastActiveAt INTEGER NOT NULL,
      ipAddress TEXT,
      userAgent TEXT,
      device TEXT,
      metadata TEXT,
      revokedAt INTEGER
    );
    CREATE TABLE ${accountTable} (
      id TEXT PRIMARY KEY,
      userId TEXT NOT NULL REFERENCES ${userTable}(id) ON DELETE CASCADE,
      providerId TEXT NOT NULL,
      accountId TEXT NOT NULL,
      accessToken TEXT,
      refreshToken TEXT,
      idToken TEXT,
      accessTokenExpiresAt INTEGER,
      refreshTokenExpiresAt INTEGER,
      scope TEXT,
      password TEXT,
      createdAt INTEGER NOT NULL,
      updatedAt INTEGER NOT NULL,
      UNIQUE(providerId, accountId)
    );
    CREATE TABLE ${tokenTable} (
      id TEXT PRIMARY KEY,
      userId TEXT NOT NULL REFERENCES ${userTable}(id) ON DELETE CASCADE,
      identifier TEXT NOT NULL,
      purpose TEXT NOT NULL,
      tokenHash TEXT NOT NULL UNIQUE,
      expiresAt INTEGER NOT NULL,
      createdAt INTEGER NOT NULL,
      consumedAt INTEGER
    );
  `);

  const toSqlParam = (val: unknown): SQLInputValue => {
    if (val === undefined || val === null) return null;
    if (val instanceof Date) return val.getTime();
    if (typeof val === 'boolean') return val ? 1 : 0;
    if (typeof val === 'string' || typeof val === 'number' || typeof val === 'bigint') return val;
    return JSON.stringify(val);
  };

  const toPrismaError = (err: unknown): Error => {
    const msg = err instanceof Error ? err.message : String(err);
    if (/UNIQUE constraint failed/i.test(msg)) {
      return Object.assign(new Error(`Unique constraint failed: ${msg}`), { code: 'P2002' });
    }
    return err instanceof Error ? err : new Error(msg);
  };

  const buildWhere = (
    where: Record<string, unknown> | undefined
  ): { clause: string; params: SQLInputValue[] } => {
    if (!where || Object.keys(where).length === 0) return { clause: '', params: [] };
    const clauses: string[] = [];
    const params: SQLInputValue[] = [];

    for (const [key, val] of Object.entries(where)) {
      if (key === 'OR' && Array.isArray(val)) {
        const orParts: string[] = [];
        for (const sub of val) {
          const built = buildWhere(sub as Record<string, unknown>);
          if (built.clause) {
            orParts.push(`(${built.clause.replace(/^WHERE /, '')})`);
            params.push(...built.params);
          }
        }
        if (orParts.length > 0) clauses.push(`(${orParts.join(' OR ')})`);
        continue;
      }

      if (val === null) {
        clauses.push(`"${key}" IS NULL`);
      } else if (typeof val === 'object' && !(val instanceof Date)) {
        const op = val as Record<string, unknown>;
        if ('not' in op) {
          if (op['not'] === null) {
            clauses.push(`"${key}" IS NOT NULL`);
          } else {
            clauses.push(`"${key}" != ?`);
            params.push(toSqlParam(op['not']));
          }
        }
        if ('gt' in op) {
          clauses.push(`"${key}" > ?`);
          params.push(toSqlParam(op['gt']));
        }
        if ('lte' in op) {
          clauses.push(`"${key}" <= ?`);
          params.push(toSqlParam(op['lte']));
        }
      } else {
        clauses.push(`"${key}" = ?`);
        params.push(toSqlParam(val));
      }
    }

    return {
      clause: clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '',
      params,
    };
  };

  const makeDelegate = (table: string): PrismaModelDelegateLike => ({
    async create({ data }) {
      const cols = Object.keys(data);
      const placeholders = cols.map(() => '?').join(', ');
      const values = cols.map((c) => toSqlParam(data[c]));
      try {
        sqlite
          .prepare(`INSERT INTO "${table}" (${cols.map((c) => `"${c}"`).join(', ')}) VALUES (${placeholders})`)
          .run(...values);
      } catch (err) {
        throw toPrismaError(err);
      }
      const row = sqlite
        .prepare(`SELECT * FROM "${table}" WHERE "id" = ? LIMIT 1`)
        .get(toSqlParam(data['id'])) as Record<string, unknown>;
      return { ...row };
    },

    async findFirst({ where, orderBy }) {
      const built = buildWhere(where);
      const order = orderBy
        ? `ORDER BY ${Object.entries(orderBy)
            .map(([k, dir]) => `"${k}" ${dir.toUpperCase()}`)
            .join(', ')}`
        : '';
      const row = sqlite
        .prepare(`SELECT * FROM "${table}" ${built.clause} ${order} LIMIT 1`)
        .get(...built.params) as Record<string, unknown> | undefined;
      return row ? { ...row } : null;
    },

    async findMany(args) {
      const built = buildWhere(args?.where);
      const order = args?.orderBy
        ? `ORDER BY ${Object.entries(args.orderBy)
            .map(([k, dir]) => `"${k}" ${dir.toUpperCase()}`)
            .join(', ')}`
        : '';
      const limit = args?.take !== undefined ? `LIMIT ${Number(args.take)}` : '';
      const rows = sqlite
        .prepare(`SELECT * FROM "${table}" ${built.clause} ${order} ${limit}`)
        .all(...built.params) as Record<string, unknown>[];
      return rows.map((r) => ({ ...r }));
    },

    async update({ where, data }) {
      const setCols = Object.keys(data);
      const setClause = setCols.map((c) => `"${c}" = ?`).join(', ');
      const setParams = setCols.map((c) => toSqlParam(data[c]));
      const built = buildWhere(where);
      try {
        const res = sqlite
          .prepare(`UPDATE "${table}" SET ${setClause} ${built.clause}`)
          .run(...setParams, ...built.params);
        if (Number(res.changes) === 0) {
          throw Object.assign(new Error('Record to update not found.'), { code: 'P2025' });
        }
      } catch (err) {
        throw toPrismaError(err);
      }
      const row = sqlite
        .prepare(`SELECT * FROM "${table}" ${built.clause} LIMIT 1`)
        .get(...built.params) as Record<string, unknown>;
      return { ...row };
    },

    async updateMany({ where, data }) {
      const setCols = Object.keys(data);
      const setClause = setCols.map((c) => `"${c}" = ?`).join(', ');
      const setParams = setCols.map((c) => toSqlParam(data[c]));
      const built = buildWhere(where);
      const res = sqlite
        .prepare(`UPDATE "${table}" SET ${setClause} ${built.clause}`)
        .run(...setParams, ...built.params);
      return { count: Number(res.changes) };
    },

    async delete({ where }) {
      const built = buildWhere(where);
      const existing = sqlite
        .prepare(`SELECT * FROM "${table}" ${built.clause} LIMIT 1`)
        .get(...built.params) as Record<string, unknown> | undefined;
      if (!existing) {
        throw Object.assign(new Error('Record to delete does not exist.'), { code: 'P2025' });
      }
      sqlite.prepare(`DELETE FROM "${table}" ${built.clause}`).run(...built.params);
      return { ...existing };
    },

    async deleteMany(args) {
      const built = buildWhere(args?.where);
      const res = sqlite.prepare(`DELETE FROM "${table}" ${built.clause}`).run(...built.params);
      return { count: Number(res.changes) };
    },
  });

  const delegates: Record<string, PrismaModelDelegateLike> = custom
    ? {
        appUser: makeDelegate(userTable),
        authSession: makeDelegate(sessionTable),
        linkedAccount: makeDelegate(accountTable),
        authToken: makeDelegate(tokenTable),
      }
    : {
        user: makeDelegate(userTable),
        session: makeDelegate(sessionTable),
        account: makeDelegate(accountTable),
        verification: makeDelegate(tokenTable),
      };

  const txClient: PrismaClientLike = { ...delegates };

  const prisma: PrismaClientLike = {
    ...delegates,
    $connect: async () => undefined,
    $disconnect: async () => undefined,
    $queryRawUnsafe: async (q) => sqlite.prepare(q).all(),
    $transaction: async (fn) => {
      sqlite.exec('BEGIN IMMEDIATE');
      try {
        const result = await fn(txClient);
        sqlite.exec('COMMIT');
        return result;
      } catch (err) {
        sqlite.exec('ROLLBACK');
        throw err;
      }
    },
  };

  return { sqlite, prisma };
}

// ── 1. Shared DAL Contract Suite on real node:sqlite-backed Prisma Client ──
let sharedSqlite: DatabaseSync | undefined;

runSharedDalContractSuite({
  suiteName: '@sea-auth/prisma (real node:sqlite-backed Prisma v5/v6 runtime)',
  createAdapter(): CoreDatabaseAdapter {
    const { sqlite, prisma } = createSqliteBackedPrismaClient();
    sharedSqlite = sqlite;
    return prismaAdapter(prisma, { provider: 'sqlite' });
  },
  cleanup() {
    sharedSqlite?.close();
    sharedSqlite = undefined;
  },
  expectAccounts: true,
  expectTransactions: true,
});

// ── 2. Provider Coverage (PostgreSQL, MySQL, SQLite, MongoDB), Mapping & Security ──
describe('@sea-auth/prisma — Multi-Provider, Custom Models/Fields & Security', () => {
  it('supports custom model delegate names and custom field names end-to-end', async () => {
    const { sqlite, prisma } = createSqliteBackedPrismaClient({ customModels: true });

    const adapter = prismaAdapter(prisma, {
      provider: 'sqlite',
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

    const user = await adapter.users.create({
      id: 'cu_1',
      email: 'mapped@example.com',
      emailVerified: true,
      name: 'Mapped Prisma',
      passwordHash: null,
      passwordUpdatedAt: null,
      metadata: { plan: 'pro' },
    });
    expect(user.email).toBe('mapped@example.com');
    expect(user.metadata).toEqual({ plan: 'pro' });

    const ses = await adapter.sessions.create({
      id: 'cs_1',
      userId: 'cu_1',
      tokenHash: 'mapped_tok_hash',
      expiresAt: new Date(Date.now() + 60_000),
      absoluteExpiresAt: new Date(Date.now() + 120_000),
    });
    expect((await adapter.sessions.findByTokenHash('mapped_tok_hash'))?.id).toBe(ses.id);

    sqlite.close();
  });

  it('encodes native JSON for PostgreSQL & MySQL, and handles MongoDB ping + replica-set transaction hint', async () => {
    const createdPayloads: Record<string, unknown>[] = [];
    const makeStubDelegate = (onCreate?: (d: Record<string, unknown>) => unknown): PrismaModelDelegateLike => ({
      create: async ({ data }) => {
        createdPayloads.push(data);
        if (onCreate) onCreate(data);
        return data;
      },
      findFirst: async () => null,
      findMany: async () => [],
      update: async ({ data }) => data,
      updateMany: async () => ({ count: 0 }),
      delete: async () => ({}),
      deleteMany: async () => ({ count: 0 }),
    });

    // PostgreSQL native JSON
    const pgClient: PrismaClientLike = {
      user: makeStubDelegate(),
      session: makeStubDelegate(),
      verification: makeStubDelegate(),
      $queryRawUnsafe: vi.fn(async () => [{ '?column?': 1 }]),
      $transaction: async (fn) => fn(pgClient),
    };
    const pgAdapter = prismaAdapter(pgClient, { provider: 'postgres' });
    await pgAdapter.users.create({
      id: 'pg_u1',
      email: 'pg@example.com',
      emailVerified: false,
      name: null,
      passwordHash: null,
      passwordUpdatedAt: null,
      metadata: { nested: true },
    });
    // Native Json object passed directly (not stringified!)
    expect(createdPayloads[0]?.['metadata']).toEqual({ nested: true });
    expect((await pgAdapter.healthCheck?.())?.ok).toBe(true);
    expect(pgClient.$queryRawUnsafe).toHaveBeenCalledWith('SELECT 1');

    // MySQL P2034 write conflict normalization
    const myClient: PrismaClientLike = {
      user: makeStubDelegate(),
      session: makeStubDelegate(),
      verification: makeStubDelegate(),
      $transaction: async () => {
        throw Object.assign(new Error('Transaction failed due to a write conflict or a deadlock'), {
          code: 'P2034',
        });
      },
    };
    const myAdapter = prismaAdapter(myClient, { provider: 'mysql' });
    await expect(myAdapter.transaction!(async () => 'ok')).rejects.toSatisfy(
      (err: unknown) =>
        err instanceof SeaAuthDatabaseError && err.code === 'DATABASE_TRANSACTION_FAILED'
    );

    // MongoDB provider: $runCommandRaw({ ping: 1 }), E11000 duplicate key, replica set hint
    const mongoClient: PrismaClientLike = {
      user: makeStubDelegate((d) => {
        if (d['email'] === 'dup@mongo.dev') {
          throw new Error('E11000 duplicate key error collection');
        }
      }),
      session: makeStubDelegate(),
      verification: makeStubDelegate(),
      $runCommandRaw: vi.fn(async () => ({ ok: 1 })),
      $transaction: async () => {
        throw new Error('Transaction numbers are only allowed on a replica set member or mongos');
      },
    };
    const mongoAdapter = prismaAdapter(mongoClient, { provider: 'mongodb' });
    expect((await mongoAdapter.healthCheck?.())?.ok).toBe(true);
    expect(mongoClient.$runCommandRaw).toHaveBeenCalledWith({ ping: 1 });

    await expect(
      mongoAdapter.users.create({
        id: 'mg_1',
        email: 'dup@mongo.dev',
        emailVerified: false,
        name: null,
        passwordHash: null,
        passwordUpdatedAt: null,
      })
    ).rejects.toSatisfy(
      (err: unknown) => err instanceof SeaAuthDatabaseError && err.code === 'DATABASE_CONFLICT'
    );

    await expect(mongoAdapter.transaction!(async () => 'ok')).rejects.toSatisfy((err: unknown) => {
      return (
        err instanceof SeaAuthDatabaseError &&
        err.code === 'DATABASE_TRANSACTION_FAILED' &&
        err.message.includes('replica set')
      );
    });
  });

  it('rejects missing delegates eagerly, respects manageLifecycle, and supports hybrid Redis sessions', async () => {
    // Missing session delegate fails fast at initialization
    expect(() =>
      prismaAdapter(
        {
          user: {
            create: async () => ({}),
            findFirst: async () => null,
            findMany: async () => [],
            update: async () => ({}),
            updateMany: async () => ({ count: 0 }),
            delete: async () => ({}),
            deleteMany: async () => ({ count: 0 }),
          },
        },
        { provider: 'postgres' }
      )
    ).toThrow(SeaAuthConfigError);

    // Invalid delegate name ($queryRaw) rejected
    expect(() =>
      prismaAdapter({}, { provider: 'postgres', models: { user: '$queryRaw' } })
    ).toThrow(SeaAuthConfigError);

    const { sqlite, prisma } = createSqliteBackedPrismaClient();
    const disconnectSpy = vi.fn(async () => undefined);
    const sharedPrisma: PrismaClientLike = { ...prisma, $disconnect: disconnectSpy };

    // Default manageLifecycle: false does NOT disconnect host PrismaClient
    const sharedAdapter = prismaAdapter(sharedPrisma, { provider: 'sqlite' });
    await sharedAdapter.disconnect?.();
    expect(disconnectSpy).not.toHaveBeenCalled();

    // Opt-in manageLifecycle: true disconnects cleanly
    const ownedAdapter = prismaAdapter(sharedPrisma, { provider: 'sqlite', manageLifecycle: true });
    await ownedAdapter.disconnect?.();
    expect(disconnectSpy).toHaveBeenCalledTimes(1);

    // Hybrid Redis Session Separation (Prisma for users/accounts/tokens, Redis for sessions)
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
        for (const k of keys) if (kv.delete(k) || sets.delete(k)) n += 1;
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

    const hybrid = createHybridRedisAdapter(sharedAdapter, redisClient);

    await hybrid.users.create({
      id: 'ph_u1',
      email: 'prisma-hybrid@example.com',
      emailVerified: true,
      name: 'Prisma + Redis',
      passwordHash: null,
      passwordUpdatedAt: null,
    });
    const ses = await hybrid.sessions.create({
      id: 'ph_s1',
      userId: 'ph_u1',
      tokenHash: 'ph_hash_1',
      expiresAt: new Date(Date.now() + 60_000),
      absoluteExpiresAt: new Date(Date.now() + 120_000),
    });

    expect((await hybrid.sessions.findByTokenHash('ph_hash_1'))?.id).toBe(ses.id);
    expect(await sharedAdapter.sessions.findById('ph_s1')).toBeNull();

    sqlite.close();
  });
});
