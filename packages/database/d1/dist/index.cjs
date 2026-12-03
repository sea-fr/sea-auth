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
  createD1Adapter: () => createD1Adapter
});
module.exports = __toCommonJS(index_exports);
var import_adapters = require("@sea-auth/adapters");
var import_sea_auth = require("sea-auth");
function isD1UniqueConstraintError(err) {
  if (!err || typeof err !== "object") return false;
  const candidate = err;
  if (candidate.code === "SQLITE_CONSTRAINT_UNIQUE" || candidate.errcode === 2067) {
    return true;
  }
  if (typeof candidate.message === "string" && /UNIQUE constraint failed/i.test(candidate.message)) {
    return true;
  }
  if (candidate.cause) {
    return isD1UniqueConstraintError(candidate.cause);
  }
  return false;
}
function wrapD1Error(err, context) {
  if (err instanceof import_sea_auth.SeaAuthError) throw err;
  if (isD1UniqueConstraintError(err)) {
    throw new import_sea_auth.SeaAuthDatabaseError("DATABASE_CONFLICT", `${context}: unique constraint violation.`, {
      cause: err
    });
  }
  throw new import_sea_auth.SeaAuthDatabaseError("DATABASE_QUERY_FAILED", `${context} failed.`, {
    cause: err
  });
}
function d1ChangesCount(result) {
  const changes = result.meta?.changes;
  return typeof changes === "number" ? changes : 0;
}
function createD1Adapter(db, options = {}) {
  const tables = (0, import_adapters.resolveTableNames)(options);
  const q = (id) => `"${id}"`;
  const migrations = new import_adapters.SqlMigrationRunner(
    {
      dialect: "sqlite",
      async execute(sql, params) {
        if (params && params.length > 0) {
          await db.prepare(sql).bind(...params).run();
          return;
        }
        try {
          await db.prepare(sql).run();
        } catch (err) {
          if (db.exec) {
            await db.exec(sql);
            return;
          }
          throw err;
        }
      },
      async query(sql, params) {
        const stmt = params && params.length > 0 ? db.prepare(sql).bind(...params) : db.prepare(sql);
        const res = await stmt.all();
        return res.results ?? [];
      }
    },
    options
  );
  const adapter = {
    name: "@sea-auth/d1",
    dialect: "sqlite",
    supportsTransactions: false,
    migrations,
    batch(statements) {
      return db.batch(statements);
    },
    async connect() {
      if (options.autoMigrate) {
        await migrations.up();
      }
    },
    async disconnect() {
    },
    async healthCheck() {
      const started = Date.now();
      try {
        await db.prepare("SELECT 1 AS ok").first();
        return { ok: true, latencyMs: Date.now() - started };
      } catch {
        return { ok: false, latencyMs: Date.now() - started };
      }
    },
    users: {
      async create(input) {
        const nowIso = (/* @__PURE__ */ new Date()).toISOString();
        const safeId = (0, import_adapters.assertStrictString)(input.id, "id");
        try {
          await db.prepare(
            `INSERT INTO ${q(tables.users)} ("id", "email", "email_verified", "name", "password_hash", "password_updated_at", "metadata", "created_at", "updated_at")
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
          ).bind(
            safeId,
            (0, import_adapters.assertStrictString)(input.email, "email"),
            input.emailVerified ? 1 : 0,
            input.name,
            input.passwordHash,
            input.passwordUpdatedAt ? input.passwordUpdatedAt.toISOString() : null,
            (0, import_adapters.serializeJsonColumn)(input.metadata),
            nowIso,
            nowIso
          ).run();
          const row = await db.prepare(`SELECT * FROM ${q(tables.users)} WHERE "id" = ? LIMIT 1`).bind(safeId).first();
          if (!row) {
            throw new import_sea_auth.SeaAuthDatabaseError(
              "DATABASE_QUERY_FAILED",
              "D1 INSERT completed but user row could not be read."
            );
          }
          return (0, import_adapters.mapUserRow)(row);
        } catch (err) {
          wrapD1Error(err, "d1.users.create");
        }
      },
      async findById(id) {
        try {
          const row = await db.prepare(`SELECT * FROM ${q(tables.users)} WHERE "id" = ? LIMIT 1`).bind((0, import_adapters.assertStrictString)(id, "id")).first();
          return row ? (0, import_adapters.mapUserRow)(row) : null;
        } catch (err) {
          wrapD1Error(err, "d1.users.findById");
        }
      },
      async findByEmail(normalizedEmail) {
        try {
          const row = await db.prepare(`SELECT * FROM ${q(tables.users)} WHERE "email" = ? LIMIT 1`).bind((0, import_adapters.assertStrictString)(normalizedEmail, "email")).first();
          return row ? (0, import_adapters.mapUserRow)(row) : null;
        } catch (err) {
          wrapD1Error(err, "d1.users.findByEmail");
        }
      },
      async update(id, data) {
        const sets = [];
        const params = [];
        if (data.email !== void 0) {
          sets.push('"email" = ?');
          params.push((0, import_adapters.assertStrictString)(data.email, "email"));
        }
        if (data.emailVerified !== void 0) {
          sets.push('"email_verified" = ?');
          params.push(data.emailVerified ? 1 : 0);
        }
        if (data.name !== void 0) {
          sets.push('"name" = ?');
          params.push(data.name);
        }
        if (data.passwordHash !== void 0) {
          sets.push('"password_hash" = ?');
          params.push(data.passwordHash);
        }
        if (data.passwordUpdatedAt !== void 0) {
          sets.push('"password_updated_at" = ?');
          params.push(data.passwordUpdatedAt ? data.passwordUpdatedAt.toISOString() : null);
        }
        if (data.metadata !== void 0) {
          sets.push('"metadata" = ?');
          params.push((0, import_adapters.serializeJsonColumn)(data.metadata));
        }
        const safeId = (0, import_adapters.assertStrictString)(id, "id");
        sets.push('"updated_at" = ?');
        params.push((/* @__PURE__ */ new Date()).toISOString());
        params.push(safeId);
        try {
          const res = await db.prepare(`UPDATE ${q(tables.users)} SET ${sets.join(", ")} WHERE "id" = ?`).bind(...params).run();
          if (d1ChangesCount(res) === 0) return null;
          const row = await db.prepare(`SELECT * FROM ${q(tables.users)} WHERE "id" = ? LIMIT 1`).bind(safeId).first();
          return row ? (0, import_adapters.mapUserRow)(row) : null;
        } catch (err) {
          wrapD1Error(err, "d1.users.update");
        }
      },
      async delete(id) {
        try {
          const res = await db.prepare(`DELETE FROM ${q(tables.users)} WHERE "id" = ?`).bind((0, import_adapters.assertStrictString)(id, "id")).run();
          return d1ChangesCount(res) > 0;
        } catch (err) {
          wrapD1Error(err, "d1.users.delete");
        }
      }
    },
    sessions: {
      async create(input) {
        const nowIso = (/* @__PURE__ */ new Date()).toISOString();
        const safeId = (0, import_adapters.assertStrictString)(input.id, "id");
        try {
          await db.prepare(
            `INSERT INTO ${q(tables.sessions)} ("id", "user_id", "token_hash", "expires_at", "absolute_expires_at", "created_at", "last_active_at", "ip_address", "user_agent", "device", "metadata", "revoked_at")
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`
          ).bind(
            safeId,
            (0, import_adapters.assertStrictString)(input.userId, "userId"),
            (0, import_adapters.assertStrictString)(input.tokenHash, "tokenHash"),
            input.expiresAt.toISOString(),
            input.absoluteExpiresAt.toISOString(),
            nowIso,
            nowIso,
            input.ipAddress ?? null,
            input.userAgent ?? null,
            (0, import_adapters.serializeJsonColumn)(input.device),
            (0, import_adapters.serializeJsonColumn)(input.metadata)
          ).run();
          const row = await db.prepare(`SELECT * FROM ${q(tables.sessions)} WHERE "id" = ? LIMIT 1`).bind(safeId).first();
          if (!row) {
            throw new import_sea_auth.SeaAuthDatabaseError(
              "DATABASE_QUERY_FAILED",
              "D1 INSERT completed but session row could not be read."
            );
          }
          return (0, import_adapters.mapSessionRow)(row);
        } catch (err) {
          wrapD1Error(err, "d1.sessions.create");
        }
      },
      async findById(id) {
        try {
          const row = await db.prepare(`SELECT * FROM ${q(tables.sessions)} WHERE "id" = ? LIMIT 1`).bind((0, import_adapters.assertStrictString)(id, "id")).first();
          return row ? (0, import_adapters.mapSessionRow)(row) : null;
        } catch (err) {
          wrapD1Error(err, "d1.sessions.findById");
        }
      },
      async findByTokenHash(tokenHash) {
        try {
          const row = await db.prepare(`SELECT * FROM ${q(tables.sessions)} WHERE "token_hash" = ? LIMIT 1`).bind((0, import_adapters.assertStrictString)(tokenHash, "tokenHash")).first();
          return row ? (0, import_adapters.mapSessionRow)(row) : null;
        } catch (err) {
          wrapD1Error(err, "d1.sessions.findByTokenHash");
        }
      },
      async findByUserId(userId) {
        try {
          const res = await db.prepare(
            `SELECT * FROM ${q(tables.sessions)} WHERE "user_id" = ? AND "revoked_at" IS NULL ORDER BY "created_at" ASC`
          ).bind((0, import_adapters.assertStrictString)(userId, "userId")).all();
          return (res.results ?? []).map(import_adapters.mapSessionRow);
        } catch (err) {
          wrapD1Error(err, "d1.sessions.findByUserId");
        }
      },
      async update(id, data) {
        const sets = [];
        const params = [];
        if (data.tokenHash !== void 0) {
          sets.push('"token_hash" = ?');
          params.push((0, import_adapters.assertStrictString)(data.tokenHash, "tokenHash"));
        }
        if (data.expiresAt !== void 0) {
          sets.push('"expires_at" = ?');
          params.push(data.expiresAt.toISOString());
        }
        if (data.lastActiveAt !== void 0) {
          sets.push('"last_active_at" = ?');
          params.push(data.lastActiveAt.toISOString());
        }
        if (data.ipAddress !== void 0) {
          sets.push('"ip_address" = ?');
          params.push(data.ipAddress);
        }
        if (data.userAgent !== void 0) {
          sets.push('"user_agent" = ?');
          params.push(data.userAgent);
        }
        if (data.device !== void 0) {
          sets.push('"device" = ?');
          params.push((0, import_adapters.serializeJsonColumn)(data.device));
        }
        if (data.revokedAt !== void 0) {
          sets.push('"revoked_at" = ?');
          params.push(data.revokedAt ? data.revokedAt.toISOString() : null);
        }
        const safeId = (0, import_adapters.assertStrictString)(id, "id");
        if (sets.length === 0) {
          return adapter.sessions.findById(safeId);
        }
        params.push(safeId);
        try {
          const res = await db.prepare(`UPDATE ${q(tables.sessions)} SET ${sets.join(", ")} WHERE "id" = ?`).bind(...params).run();
          if (d1ChangesCount(res) === 0) return null;
          const row = await db.prepare(`SELECT * FROM ${q(tables.sessions)} WHERE "id" = ? LIMIT 1`).bind(safeId).first();
          return row ? (0, import_adapters.mapSessionRow)(row) : null;
        } catch (err) {
          wrapD1Error(err, "d1.sessions.update");
        }
      },
      async delete(id) {
        try {
          const res = await db.prepare(`DELETE FROM ${q(tables.sessions)} WHERE "id" = ?`).bind((0, import_adapters.assertStrictString)(id, "id")).run();
          return d1ChangesCount(res) > 0;
        } catch (err) {
          wrapD1Error(err, "d1.sessions.delete");
        }
      },
      async deleteByUserId(userId, exceptSessionId) {
        try {
          if (exceptSessionId !== void 0) {
            const res2 = await db.prepare(`DELETE FROM ${q(tables.sessions)} WHERE "user_id" = ? AND "id" != ?`).bind(
              (0, import_adapters.assertStrictString)(userId, "userId"),
              (0, import_adapters.assertStrictString)(exceptSessionId, "exceptSessionId")
            ).run();
            return d1ChangesCount(res2);
          }
          const res = await db.prepare(`DELETE FROM ${q(tables.sessions)} WHERE "user_id" = ?`).bind((0, import_adapters.assertStrictString)(userId, "userId")).run();
          return d1ChangesCount(res);
        } catch (err) {
          wrapD1Error(err, "d1.sessions.deleteByUserId");
        }
      },
      async deleteExpired(now) {
        const nowIso = now.toISOString();
        try {
          const res = await db.prepare(
            `DELETE FROM ${q(tables.sessions)} WHERE "revoked_at" IS NOT NULL OR "expires_at" <= ? OR "absolute_expires_at" <= ?`
          ).bind(nowIso, nowIso).run();
          return d1ChangesCount(res);
        } catch (err) {
          wrapD1Error(err, "d1.sessions.deleteExpired");
        }
      }
    },
    verificationTokens: {
      async create(input) {
        const nowIso = (/* @__PURE__ */ new Date()).toISOString();
        const safeId = (0, import_adapters.assertStrictString)(input.id, "id");
        try {
          await db.prepare(
            `INSERT INTO ${q(tables.verificationTokens)} ("id", "user_id", "identifier", "purpose", "token_hash", "expires_at", "created_at", "consumed_at")
               VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`
          ).bind(
            safeId,
            (0, import_adapters.assertStrictString)(input.userId, "userId"),
            (0, import_adapters.assertStrictString)(input.identifier, "identifier"),
            (0, import_adapters.assertStrictString)(input.purpose, "purpose"),
            (0, import_adapters.assertStrictString)(input.tokenHash, "tokenHash"),
            input.expiresAt.toISOString(),
            nowIso
          ).run();
          const row = await db.prepare(`SELECT * FROM ${q(tables.verificationTokens)} WHERE "id" = ? LIMIT 1`).bind(safeId).first();
          if (!row) {
            throw new import_sea_auth.SeaAuthDatabaseError(
              "DATABASE_QUERY_FAILED",
              "D1 INSERT completed but verification token row could not be read."
            );
          }
          return (0, import_adapters.mapVerificationTokenRow)(row);
        } catch (err) {
          wrapD1Error(err, "d1.verificationTokens.create");
        }
      },
      async findByTokenHash(tokenHash, purpose) {
        try {
          const row = await db.prepare(
            `SELECT * FROM ${q(tables.verificationTokens)} WHERE "token_hash" = ? AND "purpose" = ? LIMIT 1`
          ).bind((0, import_adapters.assertStrictString)(tokenHash, "tokenHash"), (0, import_adapters.assertStrictString)(purpose, "purpose")).first();
          return row ? (0, import_adapters.mapVerificationTokenRow)(row) : null;
        } catch (err) {
          wrapD1Error(err, "d1.verificationTokens.findByTokenHash");
        }
      },
      async consumeByTokenHash(tokenHash, purpose, now) {
        const nowIso = now.toISOString();
        const safeHash = (0, import_adapters.assertStrictString)(tokenHash, "tokenHash");
        const safePurpose = (0, import_adapters.assertStrictString)(purpose, "purpose");
        try {
          const res = await db.prepare(
            `UPDATE ${q(tables.verificationTokens)}
               SET "consumed_at" = ?
               WHERE "token_hash" = ? AND "purpose" = ? AND "consumed_at" IS NULL AND "expires_at" > ?`
          ).bind(nowIso, safeHash, safePurpose, nowIso).run();
          if (d1ChangesCount(res) !== 1) return null;
          const row = await db.prepare(
            `SELECT * FROM ${q(tables.verificationTokens)} WHERE "token_hash" = ? AND "purpose" = ? LIMIT 1`
          ).bind(safeHash, safePurpose).first();
          return row ? (0, import_adapters.mapVerificationTokenRow)(row) : null;
        } catch (err) {
          wrapD1Error(err, "d1.verificationTokens.consumeByTokenHash");
        }
      },
      async deleteByUserAndPurpose(userId, purpose) {
        try {
          const res = await db.prepare(
            `DELETE FROM ${q(tables.verificationTokens)} WHERE "user_id" = ? AND "purpose" = ?`
          ).bind((0, import_adapters.assertStrictString)(userId, "userId"), (0, import_adapters.assertStrictString)(purpose, "purpose")).run();
          return d1ChangesCount(res);
        } catch (err) {
          wrapD1Error(err, "d1.verificationTokens.deleteByUserAndPurpose");
        }
      },
      async deleteExpired(now) {
        const nowIso = now.toISOString();
        try {
          const res = await db.prepare(
            `DELETE FROM ${q(tables.verificationTokens)} WHERE "consumed_at" IS NOT NULL OR "expires_at" <= ?`
          ).bind(nowIso).run();
          return d1ChangesCount(res);
        } catch (err) {
          wrapD1Error(err, "d1.verificationTokens.deleteExpired");
        }
      }
    }
  };
  return adapter;
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  createD1Adapter
});
//# sourceMappingURL=index.cjs.map
