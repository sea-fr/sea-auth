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
  createHybridUpstashAdapter: () => createHybridUpstashAdapter,
  createUpstashRateLimitStore: () => createUpstashRateLimitStore,
  createUpstashRedisClient: () => createUpstashRedisClient,
  createUpstashSessionRepository: () => createUpstashSessionRepository
});
module.exports = __toCommonJS(index_exports);
var import_adapters = require("@sea-auth/adapters");
var import_sea_auth = require("sea-auth");
function validateUpstashConfig(config) {
  let parsed;
  try {
    parsed = new URL(config.url);
  } catch {
    throw new import_sea_auth.SeaAuthConfigError("CONFIG_INVALID", 'Upstash REST "url" must be a valid URL.');
  }
  const host = parsed.hostname.toLowerCase();
  const isLoopback = host === "localhost" || host === "127.0.0.1" || host === "[::1]" || host === "::1";
  const allowLocalHttp = config.allowLocalhostHttp === true && isLoopback && parsed.protocol === "http:";
  if (parsed.protocol !== "https:" && !allowLocalHttp) {
    throw new import_sea_auth.SeaAuthConfigError(
      "CONFIG_INVALID",
      "Upstash REST endpoint must use HTTPS in production."
    );
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new import_sea_auth.SeaAuthConfigError(
      "CONFIG_INVALID",
      "Upstash REST URL must not contain embedded credentials."
    );
  }
  if (!config.token || config.token.trim().length === 0) {
    throw new import_sea_auth.SeaAuthConfigError("CONFIG_INVALID", 'Upstash REST "token" must be non-empty.');
  }
  const normalizedPath = parsed.pathname.endsWith("/") ? parsed.pathname.slice(0, -1) : parsed.pathname;
  return {
    baseUrl: `${parsed.origin}${normalizedPath}`,
    token: config.token
  };
}
function createUpstashRedisClient(config) {
  const { baseUrl, token } = validateUpstashConfig(config);
  const fetchImpl = config.fetch ?? globalThis.fetch;
  if (typeof fetchImpl !== "function") {
    throw new import_sea_auth.SeaAuthConfigError(
      "CONFIG_INVALID",
      "Upstash Redis REST client requires a Web Standard fetch() implementation."
    );
  }
  function buildHeaders() {
    return {
      ...config.headers ?? {},
      authorization: `Bearer ${token}`,
      "content-type": "application/json",
      accept: "application/json"
    };
  }
  async function command(parts) {
    let response;
    try {
      response = await fetchImpl(`${baseUrl}/`, {
        method: "POST",
        headers: buildHeaders(),
        body: JSON.stringify(parts)
      });
    } catch (err) {
      throw new import_sea_auth.SeaAuthDatabaseError("DATABASE_QUERY_FAILED", "Upstash REST request failed.", {
        cause: err
      });
    }
    if (!response.ok) {
      throw new import_sea_auth.SeaAuthDatabaseError(
        "DATABASE_QUERY_FAILED",
        `Upstash REST command "${String(parts[0])}" failed with HTTP ${response.status}.`
      );
    }
    const payload = await response.json();
    if (typeof payload.error === "string" && payload.error.length > 0) {
      throw new import_sea_auth.SeaAuthDatabaseError("DATABASE_QUERY_FAILED", `Upstash Redis error: ${payload.error}`);
    }
    return payload.result;
  }
  async function pipeline(commands) {
    if (commands.length === 0) return [];
    let response;
    try {
      response = await fetchImpl(`${baseUrl}/pipeline`, {
        method: "POST",
        headers: buildHeaders(),
        body: JSON.stringify(commands)
      });
    } catch (err) {
      throw new import_sea_auth.SeaAuthDatabaseError("DATABASE_QUERY_FAILED", "Upstash REST pipeline request failed.", {
        cause: err
      });
    }
    if (!response.ok) {
      throw new import_sea_auth.SeaAuthDatabaseError(
        "DATABASE_QUERY_FAILED",
        `Upstash REST pipeline failed with HTTP ${response.status}.`
      );
    }
    const envelopes = await response.json();
    return envelopes.map((entry, idx) => {
      if (typeof entry.error === "string" && entry.error.length > 0) {
        throw new import_sea_auth.SeaAuthDatabaseError(
          "DATABASE_QUERY_FAILED",
          `Upstash pipeline command #${idx} failed: ${entry.error}`
        );
      }
      return entry.result;
    });
  }
  return {
    command,
    pipeline,
    async get(key) {
      const res = await command(["GET", key]);
      return res === null || res === void 0 ? null : String(res);
    },
    async set(key, value, options) {
      const ttl = options?.EX ?? options?.ex;
      if (ttl !== void 0) {
        return command(["SET", key, value, "EX", Math.max(1, Math.trunc(ttl))]);
      }
      return command(["SET", key, value]);
    },
    async del(...keys) {
      if (keys.length === 0) return 0;
      const res = await command(["DEL", ...keys]);
      return Number(res ?? 0);
    },
    async incr(key) {
      const res = await command(["INCR", key]);
      return Number(res ?? 0);
    },
    async expire(key, seconds) {
      const res = await command(["EXPIRE", key, Math.max(1, Math.trunc(seconds))]);
      return Number(res ?? 0);
    },
    async ttl(key) {
      const res = await command(["TTL", key]);
      return Number(res ?? -2);
    },
    async sadd(key, ...members) {
      if (members.length === 0) return 0;
      const res = await command(["SADD", key, ...members]);
      return Number(res ?? 0);
    },
    async srem(key, ...members) {
      if (members.length === 0) return 0;
      const res = await command(["SREM", key, ...members]);
      return Number(res ?? 0);
    },
    async smembers(key) {
      const res = await command(["SMEMBERS", key]);
      return Array.isArray(res) ? res.map((item) => String(item)) : [];
    },
    async ping() {
      const res = await command(["PING"]);
      return typeof res === "string" ? res : "PONG";
    }
  };
}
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
function createUpstashSessionRepository(redis, options = {}) {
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
      const serialized = serializeSession(record);
      if (typeof redis.pipeline === "function") {
        await redis.pipeline([
          ["SET", sessionKey(record.id), serialized, "EX", ttl],
          ["SET", hashKey(record.tokenHash), record.id, "EX", ttl],
          ["SADD", userSetKey(record.userId), record.id]
        ]);
      } else {
        await redis.set(sessionKey(record.id), serialized, { EX: ttl });
        await redis.set(hashKey(record.tokenHash), record.id, { EX: ttl });
        await redis.sadd(userSetKey(record.userId), record.id);
      }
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
function createUpstashRateLimitStore(redis, options = {}) {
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
function createHybridUpstashAdapter(primary, redis, options = {}) {
  const upstashSessions = createUpstashSessionRepository(redis, options);
  return {
    name: `${primary.name}+@sea-auth/upstash`,
    dialect: primary.dialect,
    supportsTransactions: Boolean(primary.supportsTransactions),
    users: primary.users,
    verificationTokens: primary.verificationTokens,
    sessions: upstashSessions,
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
            sessions: upstashSessions
          })
        );
      }
    } : {}
  };
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  createHybridUpstashAdapter,
  createUpstashRateLimitStore,
  createUpstashRedisClient,
  createUpstashSessionRepository
});
//# sourceMappingURL=index.cjs.map
