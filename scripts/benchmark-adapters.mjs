#!/usr/bin/env node
/**
 * Reproducible Sea Auth Database Adapter Benchmark
 * Compares identical :memory: node:sqlite workloads across:
 *   1. Native Driver (@sea-auth/sqlite)
 *   2. Drizzle ORM (@sea-auth/drizzle + real drizzle-orm/sqlite-proxy)
 *   3. Prisma ORM (@sea-auth/prisma + node:sqlite-backed Prisma delegate engine)
 *
 * Usage: npm run bench:db
 */
import { DatabaseSync } from 'node:sqlite';
import { performance } from 'node:perf_hooks';
import { drizzle } from 'drizzle-orm/sqlite-proxy';
import { integer, sqliteTable, text } from 'drizzle-orm/sqlite-core';
import { createSqliteAdapter } from '../packages/database/sqlite/dist/index.mjs';
import { drizzleAdapter } from '../packages/database/orm/drizzle/dist/index.mjs';
import { prismaAdapter } from '../packages/database/orm/prisma/dist/index.mjs';

const ITERATIONS = Number(process.env.BENCH_ITERATIONS ?? 500);

function toSqlParam(p) {
  if (p === undefined || p === null) return null;
  if (p instanceof Date) return p.getTime();
  if (typeof p === 'boolean') return p ? 1 : 0;
  if (typeof p === 'string' || typeof p === 'number' || typeof p === 'bigint') return p;
  return JSON.stringify(p);
}

const seaAuthUsers = sqliteTable('sea_auth_users', {
  id: text('id').primaryKey(),
  email: text('email').notNull().unique(),
  emailVerified: integer('email_verified', { mode: 'boolean' }).notNull().default(false),
  name: text('name'),
  passwordHash: text('password_hash'),
  passwordUpdatedAt: integer('password_updated_at', { mode: 'timestamp_ms' }),
  metadata: text('metadata', { mode: 'json' }),
  createdAt: integer('created_at', { mode: 'timestamp_ms' }).notNull(),
  updatedAt: integer('updated_at', { mode: 'timestamp_ms' }).notNull(),
});

const seaAuthSessions = sqliteTable('sea_auth_sessions', {
  id: text('id').primaryKey(),
  userId: text('user_id').notNull(),
  tokenHash: text('token_hash').notNull().unique(),
  expiresAt: integer('expires_at', { mode: 'timestamp_ms' }).notNull(),
  absoluteExpiresAt: integer('absolute_expires_at', { mode: 'timestamp_ms' }).notNull(),
  createdAt: integer('created_at', { mode: 'timestamp_ms' }).notNull(),
  lastActiveAt: integer('last_active_at', { mode: 'timestamp_ms' }).notNull(),
  ipAddress: text('ip_address'),
  userAgent: text('user_agent'),
  device: text('device', { mode: 'json' }),
  metadata: text('metadata', { mode: 'json' }),
  revokedAt: integer('revoked_at', { mode: 'timestamp_ms' }),
});

const seaAuthVerificationTokens = sqliteTable('sea_auth_verification_tokens', {
  id: text('id').primaryKey(),
  userId: text('user_id').notNull(),
  identifier: text('identifier').notNull(),
  purpose: text('purpose').notNull(),
  tokenHash: text('token_hash').notNull().unique(),
  expiresAt: integer('expires_at', { mode: 'timestamp_ms' }).notNull(),
  createdAt: integer('created_at', { mode: 'timestamp_ms' }).notNull(),
  consumedAt: integer('consumed_at', { mode: 'timestamp_ms' }),
});

function initBaseTables(sqlite, camelCaseCols = false) {
  sqlite.exec('PRAGMA foreign_keys = ON;');
  if (!camelCaseCols) {
    sqlite.exec(`
      CREATE TABLE sea_auth_users (
        id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, email_verified INTEGER NOT NULL DEFAULT 0,
        name TEXT, password_hash TEXT, password_updated_at INTEGER, metadata TEXT,
        created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
      );
      CREATE TABLE sea_auth_sessions (
        id TEXT PRIMARY KEY, user_id TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,
        expires_at INTEGER NOT NULL, absolute_expires_at INTEGER NOT NULL,
        created_at INTEGER NOT NULL, last_active_at INTEGER NOT NULL,
        ip_address TEXT, user_agent TEXT, device TEXT, metadata TEXT, revoked_at INTEGER
      );
      CREATE TABLE sea_auth_verification_tokens (
        id TEXT PRIMARY KEY, user_id TEXT NOT NULL, identifier TEXT NOT NULL,
        purpose TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,
        expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL, consumed_at INTEGER
      );
    `);
  } else {
    sqlite.exec(`
      CREATE TABLE sea_auth_users (
        id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, emailVerified INTEGER NOT NULL DEFAULT 0,
        name TEXT, passwordHash TEXT, passwordUpdatedAt INTEGER, metadata TEXT,
        createdAt INTEGER NOT NULL, updatedAt INTEGER NOT NULL
      );
      CREATE TABLE sea_auth_sessions (
        id TEXT PRIMARY KEY, userId TEXT NOT NULL, tokenHash TEXT NOT NULL UNIQUE,
        expiresAt INTEGER NOT NULL, absoluteExpiresAt INTEGER NOT NULL,
        createdAt INTEGER NOT NULL, lastActiveAt INTEGER NOT NULL,
        ipAddress TEXT, userAgent TEXT, device TEXT, metadata TEXT, revokedAt INTEGER
      );
      CREATE TABLE sea_auth_verification_tokens (
        id TEXT PRIMARY KEY, userId TEXT NOT NULL, identifier TEXT NOT NULL,
        purpose TEXT NOT NULL, tokenHash TEXT NOT NULL UNIQUE,
        expiresAt INTEGER NOT NULL, createdAt INTEGER NOT NULL, consumedAt INTEGER
      );
    `);
  }
}

function createPrismaSqliteHarness() {
  const sqlite = new DatabaseSync(':memory:');
  initBaseTables(sqlite, true);

  const makeDelegate = (table) => ({
    async create({ data }) {
      const cols = Object.keys(data);
      sqlite
        .prepare(`INSERT INTO "${table}" (${cols.map((c) => `"${c}"`).join(',')}) VALUES (${cols.map(() => '?').join(',')})`)
        .run(...cols.map((c) => toSqlParam(data[c])));
      return sqlite.prepare(`SELECT * FROM "${table}" WHERE "id" = ? LIMIT 1`).get(data.id);
    },
    async findFirst({ where }) {
      const entries = Object.entries(where ?? {});
      const clause = entries.length ? `WHERE ${entries.map(([k]) => `"${k}" = ?`).join(' AND ')}` : '';
      return sqlite.prepare(`SELECT * FROM "${table}" ${clause} LIMIT 1`).get(...entries.map(([, v]) => toSqlParam(v))) ?? null;
    },
    async findMany() { return []; },
    async update() { return {}; },
    async updateMany() { return { count: 0 }; },
    async delete() { return {}; },
    async deleteMany() { return { count: 0 }; },
  });

  const delegates = {
    user: makeDelegate('sea_auth_users'),
    session: makeDelegate('sea_auth_sessions'),
    verification: makeDelegate('sea_auth_verification_tokens'),
  };

  const prisma = {
    ...delegates,
    async $transaction(fn) {
      sqlite.exec('BEGIN IMMEDIATE');
      try {
        const res = await fn(delegates);
        sqlite.exec('COMMIT');
        return res;
      } catch (err) {
        sqlite.exec('ROLLBACK');
        throw err;
      }
    },
  };

  return { sqlite, prisma };
}

async function measure(label, count, fn) {
  const start = performance.now();
  for (let i = 0; i < count; i += 1) {
    await fn(i);
  }
  const totalMs = performance.now() - start;
  return {
    label,
    totalMs: Number(totalMs.toFixed(2)),
    avgUs: Number(((totalMs * 1000) / count).toFixed(1)),
    opsSec: Math.round((count / totalMs) * 1000),
  };
}

async function runSuite(name, setup) {
  const heapBefore = process.memoryUsage().heapUsed;
  const initStart = performance.now();
  const { adapter, close } = await setup();
  const initMs = Number((performance.now() - initStart).toFixed(2));

  const now = Date.now();
  const userCreate = await measure('user.create', ITERATIONS, (i) =>
    adapter.users.create({
      id: `u_${i}`,
      email: `bench_${i}@example.com`,
      emailVerified: true,
      name: `Bench User ${i}`,
      passwordHash: null,
      passwordUpdatedAt: null,
    })
  );

  const userLookup = await measure('user.findByEmail', ITERATIONS, (i) =>
    adapter.users.findByEmail(`bench_${i}@example.com`)
  );

  await measure('session.create', ITERATIONS, (i) =>
    adapter.sessions.create({
      id: `s_${i}`,
      userId: `u_${i}`,
      tokenHash: `th_${i}`,
      expiresAt: new Date(now + 3600_000),
      absoluteExpiresAt: new Date(now + 86400_000),
    })
  );

  const sessionLookup = await measure('session.findByTokenHash', ITERATIONS, (i) =>
    adapter.sessions.findByTokenHash(`th_${i}`)
  );

  const txRounds = Math.max(50, Math.floor(ITERATIONS / 5));
  const txOverhead = await measure('transaction(user.create)', txRounds, (i) =>
    adapter.transaction(async (tx) =>
      tx.users.create({
        id: `tx_u_${i}`,
        email: `tx_${i}@example.com`,
        emailVerified: false,
        name: null,
        passwordHash: null,
        passwordUpdatedAt: null,
      })
    )
  );

  const heapDeltaKb = Math.round((process.memoryUsage().heapUsed - heapBefore) / 1024);
  close();

  return {
    adapter: name,
    initMs,
    userCreateAvgUs: userCreate.avgUs,
    userLookupAvgUs: userLookup.avgUs,
    sessionLookupAvgUs: sessionLookup.avgUs,
    txCreateAvgUs: txOverhead.avgUs,
    heapDeltaKb,
  };
}

async function main() {
  const results = [];

  results.push(
    await runSuite('Native (@sea-auth/sqlite)', async () => {
      const sqlite = new DatabaseSync(':memory:');
      const adapter = createSqliteAdapter(sqlite);
      await adapter.migrations.up();
      return { adapter, close: () => sqlite.close() };
    })
  );

  results.push(
    await runSuite('Drizzle (@sea-auth/drizzle)', async () => {
      const sqlite = new DatabaseSync(':memory:');
      initBaseTables(sqlite, false);
      const db = drizzle(async (sqlStr, params, method) => {
        const bound = params.map(toSqlParam);
        const stmt = sqlite.prepare(sqlStr);
        if (method === 'run') {
          stmt.run(...bound);
          return { rows: [] };
        }
        const rows = stmt.all(...bound);
        return { rows: rows.map((r) => Object.values(r)) };
      });
      const adapter = drizzleAdapter(db, {
        provider: 'sqlite',
        tables: {
          user: seaAuthUsers,
          session: seaAuthSessions,
          verification: seaAuthVerificationTokens,
        },
      });
      return { adapter, close: () => sqlite.close() };
    })
  );

  results.push(
    await runSuite('Prisma (@sea-auth/prisma)', async () => {
      const { sqlite, prisma } = createPrismaSqliteHarness();
      const adapter = prismaAdapter(prisma, { provider: 'sqlite' });
      return { adapter, close: () => sqlite.close() };
    })
  );

  console.log(`\nSea Auth Adapter Benchmark (Node ${process.version}, ${ITERATIONS} ops/metric, :memory: node:sqlite)\n`);
  console.table(results);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
