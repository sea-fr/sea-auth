import { describe, expect, it } from 'vitest';
import { SeaAuth, SeaAuthConfigError, createMemoryAdapter } from 'sea-auth';
import {
  createHybridUpstashAdapter,
  createUpstashRateLimitStore,
  createUpstashRedisClient,
  createUpstashSessionRepository,
} from '@sea-auth/upstash';

/**
 * In-memory HTTP Upstash REST wire server harness simulating `POST /` and `POST /pipeline`
 * with Bearer token auth, `EX` TTL expiration, sets, and atomic integer counters.
 */
function createUpstashRestFetchHarness(expectedToken: string) {
  const kv = new Map<string, { value: string; expiresAtMs?: number }>();
  const sets = new Map<string, Set<string>>();

  const prune = (key: string) => {
    const entry = kv.get(key);
    if (entry?.expiresAtMs !== undefined && entry.expiresAtMs <= Date.now()) {
      kv.delete(key);
      return undefined;
    }
    return entry;
  };

  const executeCmd = (parts: unknown[]): unknown => {
    const cmd = String(parts[0]).toUpperCase();
    switch (cmd) {
      case 'PING':
        return 'PONG';
      case 'GET': {
        const key = String(parts[1]);
        return prune(key)?.value ?? null;
      }
      case 'SET': {
        const key = String(parts[1]);
        const value = String(parts[2]);
        const exIdx = parts.findIndex((p) => String(p).toUpperCase() === 'EX');
        const ttlSec = exIdx >= 0 ? Number(parts[exIdx + 1]) : undefined;
        kv.set(key, {
          value,
          ...(ttlSec !== undefined ? { expiresAtMs: Date.now() + ttlSec * 1000 } : {}),
        });
        return 'OK';
      }
      case 'DEL': {
        let count = 0;
        for (const k of parts.slice(1)) {
          const key = String(k);
          if (kv.delete(key)) count += 1;
          if (sets.delete(key)) count += 1;
        }
        return count;
      }
      case 'INCR': {
        const key = String(parts[1]);
        const cur = prune(key);
        const nextVal = (cur ? Number.parseInt(cur.value, 10) || 0 : 0) + 1;
        kv.set(key, {
          value: String(nextVal),
          ...(cur?.expiresAtMs !== undefined ? { expiresAtMs: cur.expiresAtMs } : {}),
        });
        return nextVal;
      }
      case 'EXPIRE': {
        const key = String(parts[1]);
        const sec = Number(parts[2]);
        const cur = prune(key);
        if (!cur) return 0;
        kv.set(key, { value: cur.value, expiresAtMs: Date.now() + sec * 1000 });
        return 1;
      }
      case 'TTL': {
        const key = String(parts[1]);
        const cur = prune(key);
        if (!cur) return -2;
        if (cur.expiresAtMs === undefined) return -1;
        return Math.max(1, Math.ceil((cur.expiresAtMs - Date.now()) / 1000));
      }
      case 'SADD': {
        const key = String(parts[1]);
        const set = sets.get(key) ?? new Set<string>();
        let added = 0;
        for (const m of parts.slice(2)) {
          const val = String(m);
          if (!set.has(val)) {
            set.add(val);
            added += 1;
          }
        }
        sets.set(key, set);
        return added;
      }
      case 'SREM': {
        const key = String(parts[1]);
        const set = sets.get(key);
        if (!set) return 0;
        let removed = 0;
        for (const m of parts.slice(2)) {
          if (set.delete(String(m))) removed += 1;
        }
        return removed;
      }
      case 'SMEMBERS': {
        const key = String(parts[1]);
        return Array.from(sets.get(key) ?? []);
      }
      default:
        return { error: `Unsupported command ${cmd}` };
    }
  };

  const fetchHarness: typeof fetch = async (input, init) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const authHeader =
      init?.headers && !Array.isArray(init.headers)
        ? (init.headers as Record<string, string>)['authorization']
        : undefined;

    if (authHeader !== `Bearer ${expectedToken}`) {
      return new Response(JSON.stringify({ error: 'Unauthorized' }), { status: 401 });
    }

    const body = JSON.parse(String(init?.body ?? '[]')) as unknown[];
    if (url.endsWith('/pipeline')) {
      const results = (body as unknown[][]).map((cmdParts) => ({
        result: executeCmd(cmdParts),
      }));
      return new Response(JSON.stringify(results), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }

    return new Response(JSON.stringify({ result: executeCmd(body) }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  };

  return { fetchHarness, kv, sets };
}

describe('@sea-auth/upstash — Edge HTTP REST Redis client, sessions & rate limiting', () => {
  it('enforces HTTPS URL and credential safety checks', () => {
    expect(() =>
      createUpstashRedisClient({
        url: 'http://example-upstash.upstash.io',
        token: 'tok_secret',
      })
    ).toThrow(SeaAuthConfigError);

    expect(() =>
      createUpstashRedisClient({
        url: 'https://user:pass@example-upstash.upstash.io',
        token: 'tok_secret',
      })
    ).toThrow(SeaAuthConfigError);

    expect(() =>
      createUpstashRedisClient({
        url: 'https://example-upstash.upstash.io',
        token: '   ',
      })
    ).toThrow(SeaAuthConfigError);
  });

  it('executes REST commands, pipelines, session CRUD + rotation, and distributed rate limiting', async () => {
    const { fetchHarness } = createUpstashRestFetchHarness('upstash_test_token_123');
    const upstash = createUpstashRedisClient({
      url: 'https://sea-auth-test.upstash.io',
      token: 'upstash_test_token_123',
      fetch: fetchHarness,
    });

    expect(await upstash.ping?.()).toBe('PONG');

    const sessions = createUpstashSessionRepository(upstash, { keyPrefix: 'test_upstash:' });
    const now = Date.now();
    const s1 = await sessions.create({
      id: 'ses_up_1',
      userId: 'usr_up_1',
      tokenHash: 'hash_up_1',
      expiresAt: new Date(now + 60_000),
      absoluteExpiresAt: new Date(now + 3_600_000),
      ipAddress: '198.51.100.1',
      userAgent: 'Cloudflare-Worker/1.0',
    });

    expect(s1.id).toBe('ses_up_1');
    expect((await sessions.findByTokenHash('hash_up_1'))?.userId).toBe('usr_up_1');

    // Token rotation deletes stale hash index and sets new one
    await sessions.update('ses_up_1', { tokenHash: 'hash_up_1_rot' });
    expect(await sessions.findByTokenHash('hash_up_1')).toBeNull();
    expect((await sessions.findByTokenHash('hash_up_1_rot'))?.id).toBe('ses_up_1');

    // Rate limit store increments atomically and enforces threshold
    const rl = createUpstashRateLimitStore(upstash, { keyPrefix: 'test_rl:' });
    const hit1 = await rl.increment('login:ip1', 60, 2);
    expect(hit1.allowed).toBe(true);
    expect(hit1.remaining).toBe(1);
    const hit2 = await rl.increment('login:ip1', 60, 2);
    expect(hit2.allowed).toBe(true);
    expect(hit2.remaining).toBe(0);
    const hit3 = await rl.increment('login:ip1', 60, 2);
    expect(hit3.allowed).toBe(false);
    expect(hit3.remaining).toBe(0);

    await rl.reset('login:ip1');
    const afterReset = await rl.increment('login:ip1', 60, 2);
    expect(afterReset.count).toBe(1);
  });

  it('powers hybrid SeaAuth lifecycle with primary DB users + Upstash sessions', async () => {
    const { fetchHarness } = createUpstashRestFetchHarness('upstash_hybrid_token');
    const upstash = createUpstashRedisClient({
      url: 'https://sea-auth-hybrid.upstash.io',
      token: 'upstash_hybrid_token',
      fetch: fetchHarness,
    });

    const primary = createMemoryAdapter();
    const hybrid = createHybridUpstashAdapter(primary, upstash);

    const health = await hybrid.healthCheck!();
    expect(health.ok).toBe(true);

    const auth = SeaAuth({
      secret: 'sea_auth_upstash_hybrid_test_secret_32_bytes_ok',
      database: hybrid,
      password: { argon2id: { memoryCost: 12288, timeCost: 2, parallelism: 1 } },
      rateLimit: { store: createUpstashRateLimitStore(upstash) },
    });

    const up = await auth.signUp({
      email: 'edge@example.com',
      password: 'EdgePassword!2026',
      name: 'Edge User',
    });

    const validated = await auth.getSession({ sessionToken: up.token! });
    expect(validated?.user.email).toBe('edge@example.com');
    expect(up.session).not.toBeNull();
    expect(validated?.session.id).toBe(up.session!.id);

    await auth.signOut({ sessionToken: up.token! });
    expect(await auth.getSession({ sessionToken: up.token! })).toBeNull();
  });
});
