import { createMongoAdapter, type MongoDbLike } from '@sea-auth/mongodb';
import { createMySqlAdapter, type MySqlPoolLike } from '@sea-auth/mysql';
import { createPostgresAdapter, type PgPoolLike } from '@sea-auth/postgres';
import {
  createHybridRedisAdapter,
  createRedisRateLimitStore,
  type RedisClientLike,
} from '@sea-auth/redis';
import { describe, expect, it } from 'vitest';
import { runSharedDalContractSuite } from './shared-dal-contract';

const POSTGRES_URL = process.env['SEA_AUTH_TEST_POSTGRES_URL'];
const MYSQL_URL = process.env['SEA_AUTH_TEST_MYSQL_URL'];
const MONGODB_URL = process.env['SEA_AUTH_TEST_MONGODB_URL'];
const REDIS_URL = process.env['SEA_AUTH_TEST_REDIS_URL'];

async function dynamicImport<T>(specifier: string): Promise<T> {
  return (await import(/* @vite-ignore */ specifier)) as T;
}

describe('Phase 9 — Live-DB Contract Suite Readiness', () => {
  it('reports configured live external database drivers (opt-in via SEA_AUTH_TEST_* env vars)', () => {
    const active = [
      POSTGRES_URL ? 'postgres' : null,
      MYSQL_URL ? 'mysql' : null,
      MONGODB_URL ? 'mongodb' : null,
      REDIS_URL ? 'redis' : null,
    ].filter(Boolean);

    expect(Array.isArray(active)).toBe(true);
  });
});

if (POSTGRES_URL) {
  let pgPool: (PgPoolLike & { end(): Promise<void> }) | undefined;

  runSharedDalContractSuite({
    suiteName: 'Live PostgreSQL (@sea-auth/postgres)',
    async createAdapter() {
      const pgMod = await dynamicImport<{
        Pool: new (opts: { connectionString: string }) => PgPoolLike & { end(): Promise<void> };
      }>('pg');
      pgPool = new pgMod.Pool({ connectionString: POSTGRES_URL });
      const adapter = createPostgresAdapter(pgPool, { autoMigrate: false });
      await pgPool.query(
        'DROP TABLE IF EXISTS "sea_auth_verification_tokens", "sea_auth_sessions", "sea_auth_accounts", "sea_auth_users" CASCADE'
      );
      await adapter.migrations.up();
      await adapter.connect?.();
      return adapter;
    },
    async cleanup() {
      await pgPool?.end().catch(() => {});
      pgPool = undefined;
    },
    expectAccounts: false,
    expectTransactions: true,
  });
}

if (MYSQL_URL) {
  let mysqlPool: (MySqlPoolLike & { end(): Promise<void> }) | undefined;

  runSharedDalContractSuite({
    suiteName: 'Live MySQL (@sea-auth/mysql)',
    async createAdapter() {
      const mysqlMod = await dynamicImport<{
        createPool: (uri: string) => MySqlPoolLike & { end(): Promise<void> };
      }>('mysql2/promise');
      mysqlPool = mysqlMod.createPool(MYSQL_URL);
      const adapter = createMySqlAdapter(mysqlPool, { autoMigrate: false });
      await mysqlPool.execute('SET FOREIGN_KEY_CHECKS = 0');
      await mysqlPool.execute('DROP TABLE IF EXISTS `sea_auth_verification_tokens`');
      await mysqlPool.execute('DROP TABLE IF EXISTS `sea_auth_sessions`');
      await mysqlPool.execute('DROP TABLE IF EXISTS `sea_auth_accounts`');
      await mysqlPool.execute('DROP TABLE IF EXISTS `sea_auth_users`');
      await mysqlPool.execute('SET FOREIGN_KEY_CHECKS = 1');
      await adapter.migrations.up();
      await adapter.connect?.();
      return adapter;
    },
    async cleanup() {
      await mysqlPool?.end().catch(() => {});
      mysqlPool = undefined;
    },
    expectAccounts: false,
    expectTransactions: true,
  });
}

if (MONGODB_URL) {
  let mongoClient: { connect(): Promise<void>; db(name?: string): MongoDbLike; close(): Promise<void> } | undefined;

  runSharedDalContractSuite({
    suiteName: 'Live MongoDB (@sea-auth/mongodb)',
    async createAdapter() {
      const mongoMod = await dynamicImport<{
        MongoClient: new (uri: string) => {
          connect(): Promise<void>;
          db(name?: string): MongoDbLike;
          close(): Promise<void>;
        };
      }>('mongodb');
      mongoClient = new mongoMod.MongoClient(MONGODB_URL);
      await mongoClient.connect();
      const db = mongoClient.db('sea_auth_test');
      await db.collection('sea_auth_users').deleteMany({});
      await db.collection('sea_auth_sessions').deleteMany({});
      await db.collection('sea_auth_verification_tokens').deleteMany({});
      const adapter = createMongoAdapter(db, { ensureIndexesOnConnect: true });
      await adapter.connect?.();
      return adapter;
    },
    async cleanup() {
      await mongoClient?.close().catch(() => {});
      mongoClient = undefined;
    },
    expectAccounts: false,
    expectTransactions: false,
  });
}

if (REDIS_URL && POSTGRES_URL) {
  let pgPool: (PgPoolLike & { end(): Promise<void> }) | undefined;
  let redisClient:
    | (RedisClientLike & {
        flushdb(): Promise<string>;
        quit(): Promise<string>;
      })
    | undefined;

  runSharedDalContractSuite({
    suiteName: 'Live Hybrid PostgreSQL + Redis (@sea-auth/redis)',
    async createAdapter() {
      const [pgMod, redisMod] = await Promise.all([
        dynamicImport<{
          Pool: new (opts: { connectionString: string }) => PgPoolLike & { end(): Promise<void> };
        }>('pg'),
        dynamicImport<{
          default: new (url: string) => RedisClientLike & {
            flushdb(): Promise<string>;
            quit(): Promise<string>;
          };
        }>('ioredis'),
      ]);

      pgPool = new pgMod.Pool({ connectionString: POSTGRES_URL });
      const primary = createPostgresAdapter(pgPool, { autoMigrate: false });
      await pgPool.query(
        'DROP TABLE IF EXISTS "sea_auth_verification_tokens", "sea_auth_sessions", "sea_auth_accounts", "sea_auth_users" CASCADE'
      );
      await primary.migrations.up();

      redisClient = new redisMod.default(REDIS_URL);
      await redisClient.flushdb();

      const hybrid = createHybridRedisAdapter(primary, redisClient, {
        keyPrefix: 'sea_auth_live_test:',
      });
      await hybrid.connect?.();
      return hybrid;
    },
    async cleanup() {
      await redisClient?.quit().catch(() => {});
      await pgPool?.end().catch(() => {});
      redisClient = undefined;
      pgPool = undefined;
    },
    expectAccounts: false,
    expectTransactions: true,
  });

  describe('Live Redis Rate Limit Store (@sea-auth/redis)', () => {
    it('enforces distributed sliding rate limit counters against live Redis', async () => {
      const redisMod = await dynamicImport<{
        default: new (url: string) => RedisClientLike & {
          flushdb(): Promise<string>;
          quit(): Promise<string>;
        };
      }>('ioredis');
      const client = new redisMod.default(REDIS_URL);
      try {
        await client.flushdb();
        const store = createRedisRateLimitStore(client, { keyPrefix: 'sea_auth_live_rl:' });

        const first = await store.increment('ip:127.0.0.1', 30, 2);
        const second = await store.increment('ip:127.0.0.1', 30, 2);
        const third = await store.increment('ip:127.0.0.1', 30, 2);

        expect(first.allowed).toBe(true);
        expect(first.remaining).toBe(1);
        expect(second.allowed).toBe(true);
        expect(second.remaining).toBe(0);
        expect(third.allowed).toBe(false);
        expect(third.retryAfterSeconds).toBeGreaterThan(0);

        await store.reset('ip:127.0.0.1');
        const afterReset = await store.increment('ip:127.0.0.1', 30, 2);
        expect(afterReset.allowed).toBe(true);
        expect(afterReset.count).toBe(1);
      } finally {
        await client.quit().catch(() => {});
      }
    });
  });
}
