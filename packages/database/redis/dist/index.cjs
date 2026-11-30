"use strict";
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// src/index.ts
var index_exports = {};
__export(index_exports, {
  createHybridRedisAdapter: () => createHybridRedisAdapter,
  createRedisRateLimitStore: () => createRedisRateLimitStore,
  createRedisSessionRepository: () => createRedisSessionRepository
});
module.exports = __toCommonJS(index_exports);
var import_adapters = require("@sea-auth/adapters");
function serializeSession(record) {
  const payload = {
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
    ...record.metadata !== void 0 ? { metadata: { ...record.metadata } } : {}
  };
  return JSON.stringify(payload);
}
function deserializeSession(raw) {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw);
    return {
      id: parsed.id,
      userId: parsed.userId,
      tokenHash: parsed.tokenHash,
      expiresAt: (0, import_adapters.toDate)(parsed.expiresAt),
      absoluteExpiresAt: (0, import_adapters.toDate)(parsed.absoluteExpiresAt),
      createdAt: (0, import_adapters.toDate)(parsed.createdAt),
      lastActiveAt: (0, import_adapters.toDate)(parsed.lastActiveAt),
      ipAddress: parsed.ipAddress ?? null,
      userAgent: parsed.userAgent ?? null,
      device: parsed.device ? { ...parsed.device } : null,
      revokedAt: (0, import_adapters.toNullableDate)(parsed.revokedAt),
      ...parsed.metadata !== void 0 ? { metadata: { ...parsed.metadata } } : {}
    };
  } catch {
    return null;
  }
}
function computeTtlSeconds(expiresAt, absoluteExpiresAt) {
  const targetMs = Math.min(expiresAt.getTime(), absoluteExpiresAt.getTime());
  return Math.max(1, Math.ceil((targetMs - Date.now()) / 1e3));
}
function createRedisSessionRepository(redis, options = {}) {
  const prefix = options.keyPrefix ?? "sea_auth:";
  const sessionKey = (id) => `${prefix}ses:${id}`;
  const hashKey = (tokenHash) => `${prefix}ses_hash:${tokenHash}`;
  const userSetKey = (userId) => `${prefix}user_ses:${userId}`;
  return {
    async create(input) {
      const now = /* @__PURE__ */ new Date();
      const record = {
        id: (0, import_adapters.assertStrictString)(input.id, "id"),
        userId: (0, import_adapters.assertStrictString)(input.userId, "userId"),
        tokenHash: (0, import_adapters.assertStrictString)(input.tokenHash, "tokenHash"),
        expiresAt: new Date(input.expiresAt.getTime()),
        absoluteExpiresAt: new Date(input.absoluteExpiresAt.getTime()),
        createdAt: now,
        lastActiveAt: now,
        ipAddress: input.ipAddress ?? null,
        userAgent: input.userAgent ?? null,
        device: input.device ? { ...input.device } : null,
        revokedAt: null,
        ...input.metadata !== void 0 ? { metadata: { ...input.metadata } } : {}
      };
      const ttl = computeTtlSeconds(record.expiresAt, record.absoluteExpiresAt);
      await redis.set(sessionKey(record.id), serializeSession(record), { EX: ttl });
      await redis.set(hashKey(record.tokenHash), record.id, { EX: ttl });
      await redis.sadd(userSetKey(record.userId), record.id);
      return record;
    },
    async findById(id) {
      const raw = await redis.get(sessionKey((0, import_adapters.assertStrictString)(id, "id")));
      return deserializeSession(raw);
    },
    async findByTokenHash(tokenHash) {
      const sessionId = await redis.get(hashKey((0, import_adapters.assertStrictString)(tokenHash, "tokenHash")));
      if (!sessionId) return null;
      const raw = await redis.get(sessionKey(sessionId));
      return deserializeSession(raw);
    },
    async findByUserId(userId) {
      const safeUserId = (0, import_adapters.assertStrictString)(userId, "userId");
      const ids = await redis.smembers(userSetKey(safeUserId));
      if (ids.length === 0) return [];
      const active = [];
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
    async update(id, data) {
      const existing = deserializeSession(await redis.get(sessionKey((0, import_adapters.assertStrictString)(id, "id"))));
      if (!existing) return null;
      const updated = {
        ...existing,
        ...data.tokenHash !== void 0 ? { tokenHash: (0, import_adapters.assertStrictString)(data.tokenHash, "tokenHash") } : {},
        ...data.expiresAt !== void 0 ? { expiresAt: new Date(data.expiresAt.getTime()) } : {},
        ...data.lastActiveAt !== void 0 ? { lastActiveAt: new Date(data.lastActiveAt.getTime()) } : {},
        ...data.ipAddress !== void 0 ? { ipAddress: data.ipAddress } : {},
        ...data.userAgent !== void 0 ? { userAgent: data.userAgent } : {},
        ...data.device !== void 0 ? { device: data.device ? { ...data.device } : null } : {},
        ...data.revokedAt !== void 0 ? { revokedAt: data.revokedAt ? new Date(data.revokedAt.getTime()) : null } : {}
      };
      const ttl = computeTtlSeconds(updated.expiresAt, updated.absoluteExpiresAt);
      if (data.tokenHash !== void 0 && data.tokenHash !== existing.tokenHash) {
        await redis.del(hashKey(existing.tokenHash));
      }
      await redis.set(sessionKey(updated.id), serializeSession(updated), { EX: ttl });
      await redis.set(hashKey(updated.tokenHash), updated.id, { EX: ttl });
      return updated;
    },
    async delete(id) {
      const safeId = (0, import_adapters.assertStrictString)(id, "id");
      const existing = deserializeSession(await redis.get(sessionKey(safeId)));
      if (!existing) return false;
      await redis.del(sessionKey(existing.id), hashKey(existing.tokenHash));
      await redis.srem(userSetKey(existing.userId), existing.id);
      return true;
    },
    async deleteByUserId(userId, exceptSessionId) {
      const safeUserId = (0, import_adapters.assertStrictString)(userId, "userId");
      const ids = await redis.smembers(userSetKey(safeUserId));
      let deletedCount = 0;
      for (const id of ids) {
        if (exceptSessionId !== void 0 && id === exceptSessionId) continue;
        const existing = deserializeSession(await redis.get(sessionKey(id)));
        if (existing) {
          await redis.del(sessionKey(id), hashKey(existing.tokenHash));
          deletedCount += 1;
        }
        await redis.srem(userSetKey(safeUserId), id);
      }
      return deletedCount;
    },
    async deleteExpired(_now) {
      return 0;
    }
  };
}
function createRedisRateLimitStore(redis, options = {}) {
  const prefix = options.keyPrefix ?? "sea_auth:rl:";
  return {
    async increment(key, windowSeconds, maxRequests) {
      const fullKey = `${prefix}${(0, import_adapters.assertStrictString)(key, "key")}`;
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
        retryAfterSeconds
      };
    },
    async reset(key) {
      await redis.del(`${prefix}${(0, import_adapters.assertStrictString)(key, "key")}`);
    }
  };
}
function createHybridRedisAdapter(primary, redis, options = {}) {
  const redisSessions = createRedisSessionRepository(redis, options);
  return {
    name: `${primary.name}+@sea-auth/redis`,
    dialect: primary.dialect,
    supportsTransactions: Boolean(primary.supportsTransactions),
    users: primary.users,
    verificationTokens: primary.verificationTokens,
    sessions: redisSessions,
    ...primary.accounts !== void 0 ? { accounts: primary.accounts } : {},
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
        redis.ping ? Promise.resolve(redis.ping()) : Promise.resolve("PONG")
      ]);
      return {
        ok: primaryHealth.ok && typeof pingRes === "string",
        latencyMs: Date.now() - started
      };
    },
    ...primary.transaction ? {
      transaction(fn) {
        return primary.transaction(
          async (primaryTx) => fn({
            ...primaryTx,
            sessions: redisSessions
          })
        );
      }
    } : {}
  };
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  createHybridRedisAdapter,
  createRedisRateLimitStore,
  createRedisSessionRepository
});
//# sourceMappingURL=index.cjs.map
