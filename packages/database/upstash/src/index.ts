import { assertStrictString, toDate, toNullableDate } from '@sea-auth/adapters';
import {
  SeaAuthConfigError,
  SeaAuthDatabaseError,
  type CoreDatabaseAdapter,
  type CreateSessionInput,
  type DeviceInfo,
  type MaybePromise,
  type RateLimitHitResult,
  type RateLimitStore,
  type SessionRecord,
  type SessionRepository,
  type UpdateSessionInput,
} from 'sea-auth';

export interface UpstashClientConfig {
  /** Upstash Redis REST URL (`https://...upstash.io`). */
  readonly url: string;
  /** Upstash Redis REST Bearer token. */
  readonly token: string;
  /** Custom Fetch implementation (defaults to `globalThis.fetch`). */
  readonly fetch?: typeof fetch;
  /** Additional request headers merged on every Upstash REST call. */
  readonly headers?: Readonly<Record<string, string>>;
  /** Allow `http://` only for loopback local testing (`localhost` / `127.0.0.1`). Default: false. */
  readonly allowLocalhostHttp?: boolean;
}

export interface UpstashStoreOptions {
  /** Key prefix for namespace isolation. Default: `"sea_auth:"`. */
  readonly keyPrefix?: string;
}

/**
 * Edge-safe Redis command interface implemented by `createUpstashRedisClient()`
 * and compatible with `@sea-auth/redis` (`RedisClientLike`) and `@upstash/redis`.
 */
export interface UpstashRedisClientLike {
  get(key: string): MaybePromise<string | null>;
  set(key: string, value: string, options?: { EX?: number; ex?: number }): MaybePromise<unknown>;
  del(...keys: string[]): MaybePromise<number>;
  incr(key: string): MaybePromise<number>;
  expire(key: string, seconds: number): MaybePromise<number | boolean>;
  ttl(key: string): MaybePromise<number>;
  sadd(key: string, ...members: string[]): MaybePromise<number>;
  srem(key: string, ...members: string[]): MaybePromise<number>;
  smembers(key: string): MaybePromise<string[]>;
  ping?(): MaybePromise<string>;
}

export interface UpstashRedisClient extends UpstashRedisClientLike {
  command<T = unknown>(parts: readonly (string | number)[]): Promise<T>;
  pipeline(commands: readonly (readonly (string | number)[])[]): Promise<readonly unknown[]>;
}

interface UpstashRestEnvelope<T = unknown> {
  readonly result?: T;
  readonly error?: string;
}

interface SerializedSession {
  readonly id: string;
  readonly userId: string;
  readonly tokenHash: string;
  readonly expiresAt: string;
  readonly absoluteExpiresAt: string;
  readonly createdAt: string;
  readonly lastActiveAt: string;
  readonly ipAddress: string | null;
  readonly userAgent: string | null;
  readonly device: DeviceInfo | null;
  readonly revokedAt: string | null;
  readonly metadata?: Readonly<Record<string, unknown>>;
}

function validateUpstashConfig(config: UpstashClientConfig): { baseUrl: string; token: string } {
  let parsed: URL;
  try {
    parsed = new URL(config.url);
  } catch {
    throw new SeaAuthConfigError('CONFIG_INVALID', 'Upstash REST "url" must be a valid URL.');
  }

  const host = parsed.hostname.toLowerCase();
  const isLoopback = host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host === '::1';
  const allowLocalHttp = config.allowLocalhostHttp === true && isLoopback && parsed.protocol === 'http:';

  if (parsed.protocol !== 'https:' && !allowLocalHttp) {
    throw new SeaAuthConfigError(
      'CONFIG_INVALID',
      'Upstash REST endpoint must use HTTPS in production.'
    );
  }

  if (parsed.username !== '' || parsed.password !== '') {
    throw new SeaAuthConfigError(
      'CONFIG_INVALID',
      'Upstash REST URL must not contain embedded credentials.'
    );
  }

  if (!config.token || config.token.trim().length === 0) {
    throw new SeaAuthConfigError('CONFIG_INVALID', 'Upstash REST "token" must be non-empty.');
  }

  const normalizedPath = parsed.pathname.endsWith('/')
    ? parsed.pathname.slice(0, -1)
    : parsed.pathname;

  return {
    baseUrl: `${parsed.origin}${normalizedPath}`,
    token: config.token,
  };
}

/**
 * Creates a lightweight, zero-dependency Web Standard `fetch` client for the Upstash Redis REST API.
 */
export function createUpstashRedisClient(config: UpstashClientConfig): UpstashRedisClient {
  const { baseUrl, token } = validateUpstashConfig(config);
  const fetchImpl = config.fetch ?? globalThis.fetch;

  if (typeof fetchImpl !== 'function') {
    throw new SeaAuthConfigError(
      'CONFIG_INVALID',
      'Upstash Redis REST client requires a Web Standard fetch() implementation.'
    );
  }

  function buildHeaders(): Record<string, string> {
    return {
      ...(config.headers ?? {}),
      authorization: `Bearer ${token}`,
      'content-type': 'application/json',
      accept: 'application/json',
    };
  }

  async function command<T = unknown>(parts: readonly (string | number)[]): Promise<T> {
    let response: Response;
    try {
      response = await fetchImpl(`${baseUrl}/`, {
        method: 'POST',
        headers: buildHeaders(),
        body: JSON.stringify(parts),
      });
    } catch (err) {
      throw new SeaAuthDatabaseError('DATABASE_QUERY_FAILED', 'Upstash REST request failed.', {
        cause: err,
      });
    }

    if (!response.ok) {
      throw new SeaAuthDatabaseError(
        'DATABASE_QUERY_FAILED',
        `Upstash REST command "${String(parts[0])}" failed with HTTP ${response.status}.`
      );
    }

    const payload = (await response.json()) as UpstashRestEnvelope<T>;
    if (typeof payload.error === 'string' && payload.error.length > 0) {
      throw new SeaAuthDatabaseError('DATABASE_QUERY_FAILED', `Upstash Redis error: ${payload.error}`);
    }

    return payload.result as T;
  }

  async function pipeline(
    commands: readonly (readonly (string | number)[])[]
  ): Promise<readonly unknown[]> {
    if (commands.length === 0) return [];

    let response: Response;
    try {
      response = await fetchImpl(`${baseUrl}/pipeline`, {
        method: 'POST',
        headers: buildHeaders(),
        body: JSON.stringify(commands),
      });
    } catch (err) {
      throw new SeaAuthDatabaseError('DATABASE_QUERY_FAILED', 'Upstash REST pipeline request failed.', {
        cause: err,
      });
    }

    if (!response.ok) {
      throw new SeaAuthDatabaseError(
        'DATABASE_QUERY_FAILED',
        `Upstash REST pipeline failed with HTTP ${response.status}.`
      );
    }

    const envelopes = (await response.json()) as readonly UpstashRestEnvelope[];
    return envelopes.map((entry, idx) => {
      if (typeof entry.error === 'string' && entry.error.length > 0) {
        throw new SeaAuthDatabaseError(
          'DATABASE_QUERY_FAILED',
          `Upstash pipeline command #${idx} failed: ${entry.error}`
        );
      }
      return entry.result;
    });
  }

  return {
    command,
    pipeline,

    async get(key: string): Promise<string | null> {
      const res = await command<string | null>(['GET', key]);
      return res === null || res === undefined ? null : String(res);
    },

    async set(key: string, value: string, options?: { EX?: number; ex?: number }): Promise<unknown> {
      const ttl = options?.EX ?? options?.ex;
      if (ttl !== undefined) {
        return command(['SET', key, value, 'EX', Math.max(1, Math.trunc(ttl))]);
      }
      return command(['SET', key, value]);
    },

    async del(...keys: string[]): Promise<number> {
      if (keys.length === 0) return 0;
      const res = await command<number>(['DEL', ...keys]);
      return Number(res ?? 0);
    },

    async incr(key: string): Promise<number> {
      const res = await command<number>(['INCR', key]);
      return Number(res ?? 0);
    },

    async expire(key: string, seconds: number): Promise<number> {
      const res = await command<number>(['EXPIRE', key, Math.max(1, Math.trunc(seconds))]);
      return Number(res ?? 0);
    },

    async ttl(key: string): Promise<number> {
      const res = await command<number>(['TTL', key]);
      return Number(res ?? -2);
    },

    async sadd(key: string, ...members: string[]): Promise<number> {
      if (members.length === 0) return 0;
      const res = await command<number>(['SADD', key, ...members]);
      return Number(res ?? 0);
    },

    async srem(key: string, ...members: string[]): Promise<number> {
      if (members.length === 0) return 0;
      const res = await command<number>(['SREM', key, ...members]);
      return Number(res ?? 0);
    },

    async smembers(key: string): Promise<string[]> {
      const res = await command<unknown[]>(['SMEMBERS', key]);
      return Array.isArray(res) ? res.map((item) => String(item)) : [];
    },

    async ping(): Promise<string> {
      const res = await command<string>(['PING']);
      return typeof res === 'string' ? res : 'PONG';
    },
  };
}

function serializeSession(record: SessionRecord): string {
  const payload: SerializedSession = {
    id: record.id,
    userId: record.userId,
    tokenHash: record.tokenHash,
    expiresAt: record.expiresAt.toISOString(),
    absoluteExpiresAt: record.absoluteExpiresAt.toISOString(),
    createdAt: record.createdAt.toISOString(),
    lastActiveAt: record.lastActiveAt.toISOString(),
    ipAddress: record.ipAddress ?? null,
    userAgent: record.userAgent ?? null,
    device: record.device ? { ...record.device } : null,
    revokedAt: record.revokedAt ? record.revokedAt.toISOString() : null,
    ...(record.metadata !== undefined ? { metadata: { ...record.metadata } } : {}),
  };
  return JSON.stringify(payload);
}

function deserializeSession(raw: string | null): SessionRecord | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as SerializedSession;
    return {
      id: parsed.id,
      userId: parsed.userId,
      tokenHash: parsed.tokenHash,
      expiresAt: toDate(parsed.expiresAt),
      absoluteExpiresAt: toDate(parsed.absoluteExpiresAt),
      createdAt: toDate(parsed.createdAt),
      lastActiveAt: toDate(parsed.lastActiveAt),
      ipAddress: parsed.ipAddress ?? null,
      userAgent: parsed.userAgent ?? null,
      device: parsed.device ? { ...parsed.device } : null,
      revokedAt: toNullableDate(parsed.revokedAt),
      ...(parsed.metadata !== undefined ? { metadata: { ...parsed.metadata } } : {}),
    };
  } catch {
    return null;
  }
}

function computeTtlSeconds(expiresAt: Date, absoluteExpiresAt: Date): number {
  const targetMs = Math.min(expiresAt.getTime(), absoluteExpiresAt.getTime());
  return Math.max(1, Math.ceil((targetMs - Date.now()) / 1000));
}

/**
 * Creates an Upstash Redis-backed `SessionRepository` using HTTPS REST calls
 * with automatic key TTLs and per-user active session tracking.
 */
export function createUpstashSessionRepository(
  redis: UpstashRedisClientLike,
  options: UpstashStoreOptions = {}
): SessionRepository {
  const prefix = options.keyPrefix ?? 'sea_auth:';
  const sessionKey = (id: string) => `${prefix}ses:${id}`;
  const hashKey = (tokenHash: string) => `${prefix}ses_hash:${tokenHash}`;
  const userSetKey = (userId: string) => `${prefix}user_ses:${userId}`;

  return {
    async create(input: CreateSessionInput): Promise<SessionRecord> {
      const now = new Date();
      const record: SessionRecord = {
        id: assertStrictString(input.id, 'id'),
        userId: assertStrictString(input.userId, 'userId'),
        tokenHash: assertStrictString(input.tokenHash, 'tokenHash'),
        expiresAt: new Date(input.expiresAt.getTime()),
        absoluteExpiresAt: new Date(input.absoluteExpiresAt.getTime()),
        createdAt: now,
        lastActiveAt: now,
        ipAddress: input.ipAddress ?? null,
        userAgent: input.userAgent ?? null,
        device: input.device ? { ...input.device } : null,
        revokedAt: null,
        ...(input.metadata !== undefined ? { metadata: { ...input.metadata } } : {}),
      };

      const ttl = computeTtlSeconds(record.expiresAt, record.absoluteExpiresAt);
      const serialized = serializeSession(record);

      if (typeof (redis as UpstashRedisClient).pipeline === 'function') {
        await (redis as UpstashRedisClient).pipeline([
          ['SET', sessionKey(record.id), serialized, 'EX', ttl],
          ['SET', hashKey(record.tokenHash), record.id, 'EX', ttl],
          ['SADD', userSetKey(record.userId), record.id],
        ]);
      } else {
        await redis.set(sessionKey(record.id), serialized, { EX: ttl });
        await redis.set(hashKey(record.tokenHash), record.id, { EX: ttl });
        await redis.sadd(userSetKey(record.userId), record.id);
      }

      return record;
    },

    async findById(id: string): Promise<SessionRecord | null> {
      const raw = await redis.get(sessionKey(assertStrictString(id, 'id')));
      return deserializeSession(raw);
    },

    async findByTokenHash(tokenHash: string): Promise<SessionRecord | null> {
      const sessionId = await redis.get(hashKey(assertStrictString(tokenHash, 'tokenHash')));
      if (!sessionId) return null;
      const raw = await redis.get(sessionKey(sessionId));
      return deserializeSession(raw);
    },

    async findByUserId(userId: string): Promise<readonly SessionRecord[]> {
      const safeUserId = assertStrictString(userId, 'userId');
      const ids = await redis.smembers(userSetKey(safeUserId));
      if (ids.length === 0) return [];

      const active: SessionRecord[] = [];
      for (const id of ids) {
        const raw = await redis.get(sessionKey(id));
        const parsed = deserializeSession(raw);
        if (!parsed) {
          await redis.srem(userSetKey(safeUserId), id);
          continue;
        }
        if (!parsed.revokedAt) {
          active.push(parsed);
        }
      }
      return active.sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime());
    },

    async update(id: string, data: UpdateSessionInput): Promise<SessionRecord | null> {
      const existing = deserializeSession(await redis.get(sessionKey(assertStrictString(id, 'id'))));
      if (!existing) return null;

      const updated: SessionRecord = {
        ...existing,
        ...(data.tokenHash !== undefined
          ? { tokenHash: assertStrictString(data.tokenHash, 'tokenHash') }
          : {}),
        ...(data.expiresAt !== undefined ? { expiresAt: new Date(data.expiresAt.getTime()) } : {}),
        ...(data.lastActiveAt !== undefined
          ? { lastActiveAt: new Date(data.lastActiveAt.getTime()) }
          : {}),
        ...(data.ipAddress !== undefined ? { ipAddress: data.ipAddress } : {}),
        ...(data.userAgent !== undefined ? { userAgent: data.userAgent } : {}),
        ...(data.device !== undefined ? { device: data.device ? { ...data.device } : null } : {}),
        ...(data.revokedAt !== undefined
          ? { revokedAt: data.revokedAt ? new Date(data.revokedAt.getTime()) : null }
          : {}),
      };

      const ttl = computeTtlSeconds(updated.expiresAt, updated.absoluteExpiresAt);
      if (data.tokenHash !== undefined && data.tokenHash !== existing.tokenHash) {
        await redis.del(hashKey(existing.tokenHash));
      }

      await redis.set(sessionKey(updated.id), serializeSession(updated), { EX: ttl });
      await redis.set(hashKey(updated.tokenHash), updated.id, { EX: ttl });
      return updated;
    },

    async delete(id: string): Promise<boolean> {
      const safeId = assertStrictString(id, 'id');
      const existing = deserializeSession(await redis.get(sessionKey(safeId)));
      if (!existing) return false;

      await redis.del(sessionKey(existing.id), hashKey(existing.tokenHash));
      await redis.srem(userSetKey(existing.userId), existing.id);
      return true;
    },

    async deleteByUserId(userId: string, exceptSessionId?: string): Promise<number> {
      const safeUserId = assertStrictString(userId, 'userId');
      const ids = await redis.smembers(userSetKey(safeUserId));
      let deletedCount = 0;

      for (const id of ids) {
        if (exceptSessionId !== undefined && id === exceptSessionId) continue;
        const existing = deserializeSession(await redis.get(sessionKey(id)));
        if (existing) {
          await redis.del(sessionKey(id), hashKey(existing.tokenHash));
          deletedCount += 1;
        }
        await redis.srem(userSetKey(safeUserId), id);
      }

      return deletedCount;
    },

    async deleteExpired(_now: Date): Promise<number> {
      // Upstash Redis automatically expires session keys via EX TTL
      return 0;
    },
  };
}

/**
 * Creates a distributed Upstash Redis-backed `RateLimitStore` safe for Edge Workers
 * and multi-region serverless functions.
 */
export function createUpstashRateLimitStore(
  redis: UpstashRedisClientLike,
  options: UpstashStoreOptions = {}
): RateLimitStore {
  const prefix = options.keyPrefix ?? 'sea_auth:rl:';

  return {
    async increment(
      key: string,
      windowSeconds: number,
      maxRequests: number
    ): Promise<RateLimitHitResult> {
      const fullKey = `${prefix}${assertStrictString(key, 'key')}`;
      const count = await redis.incr(fullKey);
      if (count === 1) {
        await redis.expire(fullKey, windowSeconds);
      }
      const currentTtl = await redis.ttl(fullKey);
      const retryAfterSeconds = currentTtl > 0 ? currentTtl : windowSeconds;
      return {
        allowed: count <= maxRequests,
        count,
        remaining: Math.max(0, maxRequests - count),
        retryAfterSeconds,
      };
    },

    async reset(key: string): Promise<void> {
      await redis.del(`${prefix}${assertStrictString(key, 'key')}`);
    },
  };
}

/**
 * Wraps any durable primary adapter (`@sea-auth/d1`, `@sea-auth/libsql`, `@sea-auth/postgres`,
 * `@sea-auth/drizzle`, etc.) with Upstash Redis HTTP REST for globally fast session reads
 * while keeping users and verification tokens in the primary database.
 */
export function createHybridUpstashAdapter(
  primary: CoreDatabaseAdapter,
  redis: UpstashRedisClientLike,
  options: UpstashStoreOptions = {}
): CoreDatabaseAdapter {
  const upstashSessions = createUpstashSessionRepository(redis, options);

  return {
    name: `${primary.name}+@sea-auth/upstash`,
    dialect: primary.dialect,
    supportsTransactions: Boolean(primary.supportsTransactions),
    users: primary.users,
    verificationTokens: primary.verificationTokens,
    sessions: upstashSessions,
    ...(primary.accounts !== undefined ? { accounts: primary.accounts } : {}),

    async connect() {
      await primary.connect?.();
    },

    async disconnect() {
      await primary.disconnect?.();
    },

    async healthCheck() {
      const started = Date.now();
      const [primaryHealth, pingRes] = await Promise.all([
        primary.healthCheck ? primary.healthCheck() : Promise.resolve({ ok: true }),
        redis.ping ? Promise.resolve(redis.ping()) : Promise.resolve('PONG'),
      ]);
      return {
        ok: primaryHealth.ok && typeof pingRes === 'string',
        latencyMs: Date.now() - started,
      };
    },

    ...(primary.transaction
      ? {
          transaction<T>(fn: (tx: CoreDatabaseAdapter) => Promise<T>): Promise<T> {
            return primary.transaction!(async (primaryTx) =>
              fn({
                ...primaryTx,
                sessions: upstashSessions,
              })
            );
          },
        }
      : {}),
  };
}
