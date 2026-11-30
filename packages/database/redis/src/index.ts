import { assertStrictString, toDate, toNullableDate } from '@sea-auth/adapters';
import type {
  CoreDatabaseAdapter,
  CreateSessionInput,
  DeviceInfo,
  MaybePromise,
  RateLimitHitResult,
  RateLimitStore,
  SessionRecord,
  SessionRepository,
  UpdateSessionInput,
} from 'sea-auth';

/**
 * Minimal Redis command interface satisfied by `ioredis`, `node-redis` adapters,
 * and Upstash HTTP Redis clients.
 */
export interface RedisClientLike {
  get(key: string): MaybePromise<string | null>;
  set(key: string, value: string, options?: { EX?: number }): MaybePromise<unknown>;
  del(...keys: string[]): MaybePromise<number>;
  incr(key: string): MaybePromise<number>;
  expire(key: string, seconds: number): MaybePromise<number | boolean>;
  ttl(key: string): MaybePromise<number>;
  sadd(key: string, ...members: string[]): MaybePromise<number>;
  srem(key: string, ...members: string[]): MaybePromise<number>;
  smembers(key: string): MaybePromise<string[]>;
  ping?(): MaybePromise<string>;
}

export interface RedisStoreOptions {
  /** Key prefix for namespace isolation. Default: "sea_auth:". */
  readonly keyPrefix?: string;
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
 * Creates a Redis-backed `SessionRepository` with automatic key TTLs and per-user session sets
 * for fast single-session lookup, token rotation, multi-device listing, and bulk revocation.
 */
export function createRedisSessionRepository(
  redis: RedisClientLike,
  options: RedisStoreOptions = {}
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
      await redis.set(sessionKey(record.id), serializeSession(record), { EX: ttl });
      await redis.set(hashKey(record.tokenHash), record.id, { EX: ttl });
      await redis.sadd(userSetKey(record.userId), record.id);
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
          // Prune expired session ID from user's index set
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
        ...(data.tokenHash !== undefined ? { tokenHash: assertStrictString(data.tokenHash, 'tokenHash') } : {}),
        ...(data.expiresAt !== undefined ? { expiresAt: new Date(data.expiresAt.getTime()) } : {}),
        ...(data.lastActiveAt !== undefined ? { lastActiveAt: new Date(data.lastActiveAt.getTime()) } : {}),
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
      // Redis automatically expires session keys via EX TTL
      return 0;
    },
  };
}

/**
 * Creates a distributed Redis-backed `RateLimitStore` safe for multi-instance production deployments.
 */
export function createRedisRateLimitStore(
  redis: RedisClientLike,
  options: RedisStoreOptions = {}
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
 * Wraps a durable primary adapter (PostgreSQL, MySQL, SQLite, or MongoDB) with Redis
 * for high-throughput session storage & revocation while keeping users and verification tokens
 * in the primary database.
 */
export function createHybridRedisAdapter(
  primary: CoreDatabaseAdapter,
  redis: RedisClientLike,
  options: RedisStoreOptions = {}
): CoreDatabaseAdapter {
  const redisSessions = createRedisSessionRepository(redis, options);

  return {
    name: `${primary.name}+@sea-auth/redis`,
    dialect: primary.dialect,
    supportsTransactions: Boolean(primary.supportsTransactions),
    users: primary.users,
    verificationTokens: primary.verificationTokens,
    sessions: redisSessions,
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
                sessions: redisSessions,
              })
            );
          },
        }
      : {}),
  };
}
