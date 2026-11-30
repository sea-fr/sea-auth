import { DatabaseSync } from 'node:sqlite';
import { describe, expect, it } from 'vitest';
import {
  createHybridRedisAdapter,
  createRedisRateLimitStore,
  createRedisSessionRepository,
  type RedisClientLike,
} from '@sea-auth/redis';
import { createSqliteAdapter } from '@sea-auth/sqlite';
import { SeaAuth } from 'sea-auth';

function createInMemoryRedis(): RedisClientLike & {
  expireKeyNow(key: string): void;
  keys(): string[];
} {
  const kv = new Map<string, { value: string; expiresAt: number | null }>();
  const sets = new Map<string, Set<string>>();

  function getLive(key: string) {
    const entry = kv.get(key);
    if (!entry) return null;
    if (entry.expiresAt !== null && Date.now() >= entry.expiresAt) {
      kv.delete(key);
      return null;
    }
    return entry;
  }

  return {
    get(key) {
      return getLive(key)?.value ?? null;
    },
    set(key, value, options) {
      const expiresAt = options?.EX ? Date.now() + options.EX * 1000 : null;
      kv.set(key, { value, expiresAt });
      return 'OK';
    },
    del(...keys) {
      let count = 0;
      for (const k of keys) {
        if (kv.delete(k)) count += 1;
        if (sets.delete(k)) count += 1;
      }
      return count;
    },
    incr(key) {
      const existing = getLive(key);
      const next = (existing ? Number(existing.value) : 0) + 1;
      kv.set(key, { value: String(next), expiresAt: existing?.expiresAt ?? null });
      return next;
    },
    expire(key, seconds) {
      const existing = getLive(key);
      if (!existing) return 0;
      existing.expiresAt = Date.now() + seconds * 1000;
      return 1;
    },
    ttl(key) {
      const existing = getLive(key);
      if (!existing) return -2;
      if (existing.expiresAt === null) return -1;
      return Math.max(0, Math.ceil((existing.expiresAt - Date.now()) / 1000));
    },
    sadd(key, ...members) {
      let set = sets.get(key);
      if (!set) {
        set = new Set();
        sets.set(key, set);
      }
      let added = 0;
      for (const m of members) {
        if (!set.has(m)) {
          set.add(m);
          added += 1;
        }
      }
      return added;
    },
    srem(key, ...members) {
      const set = sets.get(key);
      if (!set) return 0;
      let removed = 0;
      for (const m of members) {
        if (set.delete(m)) removed += 1;
      }
      return removed;
    },
    smembers(key) {
      return Array.from(sets.get(key) ?? []);
    },
    ping() {
      return 'PONG';
    },
    expireKeyNow(key) {
      kv.delete(key);
    },
    keys() {
      return Array.from(kv.keys());
    },
  };
}

describe('@sea-auth/redis — session repository, rate limit store & SQLite+Redis hybrid adapter', () => {
  it('handles session creation, tokenHash rotation invalidation, expired pruning, and selective revocation', async () => {
    const redis = createInMemoryRedis();
    const sessions = createRedisSessionRepository(redis, { keyPrefix: 'test:' });

    const expiresAt = new Date(Date.now() + 3600_000);
    const absoluteExpiresAt = new Date(Date.now() + 86400_000);

    const s1 = await sessions.create({
      id: 'ses_1',
      userId: 'usr_1',
      tokenHash: 'hash_v1',
      expiresAt,
      absoluteExpiresAt,
    });
    const s2 = await sessions.create({
      id: 'ses_2',
      userId: 'usr_1',
      tokenHash: 'hash_s2',
      expiresAt,
      absoluteExpiresAt,
    });
    expect((await sessions.findByTokenHash('hash_v1'))?.id).toBe(s1.id);

    // Rotating tokenHash must delete old hash key
    await sessions.update('ses_1', { tokenHash: 'hash_v2' });
    expect(await sessions.findByTokenHash('hash_v1')).toBeNull();
    expect((await sessions.findByTokenHash('hash_v2'))?.id).toBe('ses_1');

    // Simulating TTL expiry of ses_2 prunes it from user set on findByUserId
    redis.expireKeyNow('test:ses:ses_2');
    const active = await sessions.findByUserId('usr_1');
    expect(active.map((s) => s.id)).toEqual(['ses_1']);

    // Re-add s2 and test deleteByUserId with exceptSessionId
    await sessions.create({
      id: s2.id,
      userId: 'usr_1',
      tokenHash: 'hash_s2_new',
      expiresAt,
      absoluteExpiresAt,
    });
    const removed = await sessions.deleteByUserId('usr_1', 'ses_1');
    expect(removed).toBe(1);
    expect((await sessions.findByUserId('usr_1')).map((s) => s.id)).toEqual(['ses_1']);
  });

  it('enforces distributed fixed-window rate limiting via createRedisRateLimitStore', async () => {
    const redis = createInMemoryRedis();
    const store = createRedisRateLimitStore(redis);

    const r1 = await store.increment('signin:203.0.113.5', 60, 2);
    expect(r1).toMatchObject({ allowed: true, count: 1, remaining: 1 });

    const r2 = await store.increment('signin:203.0.113.5', 60, 2);
    expect(r2).toMatchObject({ allowed: true, count: 2, remaining: 0 });

    const r3 = await store.increment('signin:203.0.113.5', 60, 2);
    expect(r3).toMatchObject({ allowed: false, count: 3, remaining: 0 });
    expect(r3.retryAfterSeconds).toBeGreaterThan(0);

    await store.reset('signin:203.0.113.5');
    const r4 = await store.increment('signin:203.0.113.5', 60, 2);
    expect(r4).toMatchObject({ allowed: true, count: 1, remaining: 1 });
  });

  it('composes real node:sqlite primary adapter + Redis hot sessions & rate limiting in SeaAuth', async () => {
    const sqliteDb = new DatabaseSync(':memory:');
    try {
      const sqlitePrimary = createSqliteAdapter(sqliteDb, { autoMigrate: true });
      const redis = createInMemoryRedis();
      const hybrid = createHybridRedisAdapter(sqlitePrimary, redis);

      const auth = SeaAuth({
        environment: 'test',
        database: hybrid,
        password: { argon2id: { memoryCost: 12288, timeCost: 2, parallelism: 1 } },
        rateLimit: {
          enabled: true,
          maxRequests: 10,
          window: '1m',
          store: createRedisRateLimitStore(redis),
        },
      });

      await auth.init();
      expect((await hybrid.healthCheck!()).ok).toBe(true);

      const up = await auth.signUp({
        email: 'hybrid@example.com',
        password: 'HybridStrongPassword77!',
      });
      expect(up.token).toBeTruthy();

      // User persisted in real SQLite, session persisted in Redis (NOT SQLite)
      const sqliteUser = sqliteDb
        .prepare(`SELECT email FROM "sea_auth_users" WHERE id = ?`)
        .get(up.user.id) as { email: string };
      expect(sqliteUser.email).toBe('hybrid@example.com');

      const sqliteSessions = sqliteDb
        .prepare(`SELECT COUNT(*) AS cnt FROM "sea_auth_sessions"`)
        .get() as { cnt: number };
      expect(sqliteSessions.cnt).toBe(0);
      expect(redis.keys().some((k) => k.startsWith('sea_auth:ses:'))).toBe(true);

      // Rotate & sign out cleanly through Redis
      const rotated = await auth.refreshSession({
        sessionToken: up.token!,
        rotateToken: true,
      });
      expect(await auth.getSession({ sessionToken: up.token! })).toBeNull();
      expect((await auth.getSession({ sessionToken: rotated.token! }))?.user.id).toBe(up.user.id);

      await auth.signOut({ sessionToken: rotated.token! });
      expect(await auth.getSession({ sessionToken: rotated.token! })).toBeNull();
    } finally {
      sqliteDb.close();
    }
  });
});
