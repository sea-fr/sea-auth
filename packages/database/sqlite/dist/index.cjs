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
  createSqliteAdapter: () => createSqliteAdapter
});
module.exports = __toCommonJS(index_exports);
var import_adapters = require("@sea-auth/adapters");
var import_sea_auth = require("sea-auth");
function isUniqueConstraintError(err) {
  if (!err || typeof err !== "object") return false;
  const candidate = err;
  if (candidate.code === "SQLITE_CONSTRAINT_UNIQUE" || candidate.errcode === 2067) {
    return true;
  }
  const msg = candidate.message ?? "";
  return /UNIQUE constraint failed/i.test(msg);
}
function wrapSqliteError(err, context) {
  if (err instanceof import_sea_auth.SeaAuthError) throw err;
  if (isUniqueConstraintError(err)) {
    throw new import_sea_auth.SeaAuthDatabaseError("DATABASE_CONFLICT", `${context}: unique constraint violation.`, {
      cause: err
    });
  }
  throw new import_sea_auth.SeaAuthDatabaseError("DATABASE_QUERY_FAILED", `${context} failed.`, {
    cause: err
  });
}
function changesCount(res) {
  return typeof res.changes === "bigint" ? Number(res.changes) : res.changes;
}
function createSqliteAdapter(db, options = {}) {
  const tables = (0, import_adapters.resolveTableNames)(options);
  const enableForeignKeys = options.enableForeignKeys ?? true;
  const q = (id) => `"${id}"`;
  let txDepth = 0;
  if (enableForeignKeys) {
    db.exec("PRAGMA foreign_keys = ON;");
  }
  const migrations = new import_adapters.SqlMigrationRunner(
    {
      dialect: "sqlite",
      execute(sql, params) {
        if (params && params.length > 0) {
          db.prepare(sql).run(...params);
        } else {
          db.exec(sql);
        }
      },
      query(sql, params) {
        const stmt = db.prepare(sql);
        return params && params.length > 0 ? stmt.all(...params) : stmt.all();
      }
    },
    options
  );
  const adapter = {
    name: "@sea-auth/sqlite",
    dialect: "sqlite",
    supportsTransactions: true,
    migrations,
    async connect() {
      if (enableForeignKeys) {
        db.exec("PRAGMA foreign_keys = ON;");
      }
      if (options.autoMigrate) {
        await migrations.up();
      }
    },
    disconnect() {
      db.close?.();
    },
    healthCheck() {
      const started = Date.now();
      try {
        db.prepare("SELECT 1 AS ok").get();
        return { ok: true, latencyMs: Date.now() - started };
      } catch {
        return { ok: false, latencyMs: Date.now() - started };
      }
    },
    async transaction(fn) {
      const savepointName = `sp_sea_auth_${txDepth + 1}`;
      const isOuter = txDepth === 0;
      txDepth += 1;
      try {
        db.exec(isOuter ? "BEGIN IMMEDIATE;" : `SAVEPOINT ${savepointName};`);
        const result = await fn(adapter);
        db.exec(isOuter ? "COMMIT;" : `RELEASE SAVEPOINT ${savepointName};`);
        return result;
      } catch (err) {
        try {
          db.exec(isOuter ? "ROLLBACK;" : `ROLLBACK TO SAVEPOINT ${savepointName};`);
        } catch {
        }
        throw err;
      } finally {
        txDepth -= 1;
      }
    },
    users: {
      create(input) {
        const nowIso = (/* @__PURE__ */ new Date()).toISOString();
        try {
          db.prepare(
            `INSERT INTO ${q(tables.users)} ("id", "email", "email_verified", "name", "password_hash", "password_updated_at", "metadata", "created_at", "updated_at")
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
          ).run(
            (0, import_adapters.assertStrictString)(input.id, "id"),
            (0, import_adapters.assertStrictString)(input.email, "email"),
            input.emailVerified ? 1 : 0,
            input.name,
            input.passwordHash,
            input.passwordUpdatedAt ? input.passwordUpdatedAt.toISOString() : null,
            (0, import_adapters.serializeJsonColumn)(input.metadata),
            nowIso,
            nowIso
          );
          const row = db.prepare(`SELECT * FROM ${q(tables.users)} WHERE "id" = ?`).get(input.id);
          if (!row) {
            throw new import_sea_auth.SeaAuthDatabaseError("DATABASE_QUERY_FAILED", "Inserted user row could not be read.");
          }
          return (0, import_adapters.mapUserRow)(row);
        } catch (err) {
          wrapSqliteError(err, "users.create");
        }
      },
      findById(id) {
        try {
          const row = db.prepare(`SELECT * FROM ${q(tables.users)} WHERE "id" = ?`).get((0, import_adapters.assertStrictString)(id, "id"));
          return row ? (0, import_adapters.mapUserRow)(row) : null;
        } catch (err) {
          wrapSqliteError(err, "users.findById");
        }
      },
      findByEmail(normalizedEmail) {
        try {
          const row = db.prepare(`SELECT * FROM ${q(tables.users)} WHERE "email" = ?`).get((0, import_adapters.assertStrictString)(normalizedEmail, "email"));
          return row ? (0, import_adapters.mapUserRow)(row) : null;
        } catch (err) {
          wrapSqliteError(err, "users.findByEmail");
        }
      },
      update(id, data) {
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
        sets.push('"updated_at" = ?');
        params.push((/* @__PURE__ */ new Date()).toISOString());
        params.push((0, import_adapters.assertStrictString)(id, "id"));
        try {
          const res = db.prepare(`UPDATE ${q(tables.users)} SET ${sets.join(", ")} WHERE "id" = ?`).run(...params);
          if (changesCount(res) === 0) return null;
          const row = db.prepare(`SELECT * FROM ${q(tables.users)} WHERE "id" = ?`).get(id);
          return row ? (0, import_adapters.mapUserRow)(row) : null;
        } catch (err) {
          wrapSqliteError(err, "users.update");
        }
      },
      delete(id) {
        try {
          const res = db.prepare(`DELETE FROM ${q(tables.users)} WHERE "id" = ?`).run((0, import_adapters.assertStrictString)(id, "id"));
          return changesCount(res) > 0;
        } catch (err) {
          wrapSqliteError(err, "users.delete");
        }
      }
    },
    sessions: {
      create(input) {
        const nowIso = (/* @__PURE__ */ new Date()).toISOString();
        try {
          db.prepare(
            `INSERT INTO ${q(tables.sessions)} ("id", "user_id", "token_hash", "expires_at", "absolute_expires_at", "created_at", "last_active_at", "ip_address", "user_agent", "device", "metadata", "revoked_at")
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`
          ).run(
            (0, import_adapters.assertStrictString)(input.id, "id"),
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
          );
          const row = db.prepare(`SELECT * FROM ${q(tables.sessions)} WHERE "id" = ?`).get(input.id);
          if (!row) {
            throw new import_sea_auth.SeaAuthDatabaseError("DATABASE_QUERY_FAILED", "Inserted session row could not be read.");
          }
          return (0, import_adapters.mapSessionRow)(row);
        } catch (err) {
          wrapSqliteError(err, "sessions.create");
        }
      },
      findById(id) {
        try {
          const row = db.prepare(`SELECT * FROM ${q(tables.sessions)} WHERE "id" = ?`).get((0, import_adapters.assertStrictString)(id, "id"));
          return row ? (0, import_adapters.mapSessionRow)(row) : null;
        } catch (err) {
          wrapSqliteError(err, "sessions.findById");
        }
      },
      findByTokenHash(tokenHash) {
        try {
          const row = db.prepare(`SELECT * FROM ${q(tables.sessions)} WHERE "token_hash" = ?`).get((0, import_adapters.assertStrictString)(tokenHash, "tokenHash"));
          return row ? (0, import_adapters.mapSessionRow)(row) : null;
        } catch (err) {
          wrapSqliteError(err, "sessions.findByTokenHash");
        }
      },
      findByUserId(userId) {
        try {
          const rows = db.prepare(
            `SELECT * FROM ${q(tables.sessions)} WHERE "user_id" = ? AND "revoked_at" IS NULL ORDER BY "created_at" ASC`
          ).all((0, import_adapters.assertStrictString)(userId, "userId"));
          return rows.map(import_adapters.mapSessionRow);
        } catch (err) {
          wrapSqliteError(err, "sessions.findByUserId");
        }
      },
      update(id, data) {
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
        if (sets.length === 0) {
          return adapter.sessions.findById(id);
        }
        params.push((0, import_adapters.assertStrictString)(id, "id"));
        try {
          const res = db.prepare(`UPDATE ${q(tables.sessions)} SET ${sets.join(", ")} WHERE "id" = ?`).run(...params);
          if (changesCount(res) === 0) return null;
          const row = db.prepare(`SELECT * FROM ${q(tables.sessions)} WHERE "id" = ?`).get(id);
          return row ? (0, import_adapters.mapSessionRow)(row) : null;
        } catch (err) {
          wrapSqliteError(err, "sessions.update");
        }
      },
      delete(id) {
        try {
          const res = db.prepare(`DELETE FROM ${q(tables.sessions)} WHERE "id" = ?`).run((0, import_adapters.assertStrictString)(id, "id"));
          return changesCount(res) > 0;
        } catch (err) {
          wrapSqliteError(err, "sessions.delete");
        }
      },
      deleteByUserId(userId, exceptSessionId) {
        try {
          if (exceptSessionId !== void 0) {
            const res2 = db.prepare(
              `DELETE FROM ${q(tables.sessions)} WHERE "user_id" = ? AND "id" != ?`
            ).run(
              (0, import_adapters.assertStrictString)(userId, "userId"),
              (0, import_adapters.assertStrictString)(exceptSessionId, "exceptSessionId")
            );
            return changesCount(res2);
          }
          const res = db.prepare(`DELETE FROM ${q(tables.sessions)} WHERE "user_id" = ?`).run((0, import_adapters.assertStrictString)(userId, "userId"));
          return changesCount(res);
        } catch (err) {
          wrapSqliteError(err, "sessions.deleteByUserId");
        }
      },
      deleteExpired(now) {
        const nowIso = now.toISOString();
        try {
          const res = db.prepare(
            `DELETE FROM ${q(tables.sessions)} WHERE "revoked_at" IS NOT NULL OR "expires_at" <= ? OR "absolute_expires_at" <= ?`
          ).run(nowIso, nowIso);
          return changesCount(res);
        } catch (err) {
          wrapSqliteError(err, "sessions.deleteExpired");
        }
      }
    },
    verificationTokens: {
      create(input) {
        const nowIso = (/* @__PURE__ */ new Date()).toISOString();
        try {
          db.prepare(
            `INSERT INTO ${q(tables.verificationTokens)} ("id", "user_id", "identifier", "purpose", "token_hash", "expires_at", "created_at", "consumed_at")
             VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`
          ).run(
            (0, import_adapters.assertStrictString)(input.id, "id"),
            (0, import_adapters.assertStrictString)(input.userId, "userId"),
            (0, import_adapters.assertStrictString)(input.identifier, "identifier"),
            (0, import_adapters.assertStrictString)(input.purpose, "purpose"),
            (0, import_adapters.assertStrictString)(input.tokenHash, "tokenHash"),
            input.expiresAt.toISOString(),
            nowIso
          );
          const row = db.prepare(`SELECT * FROM ${q(tables.verificationTokens)} WHERE "id" = ?`).get(input.id);
          if (!row) {
            throw new import_sea_auth.SeaAuthDatabaseError("DATABASE_QUERY_FAILED", "Inserted token row could not be read.");
          }
          return (0, import_adapters.mapVerificationTokenRow)(row);
        } catch (err) {
          wrapSqliteError(err, "verificationTokens.create");
        }
      },
      findByTokenHash(tokenHash, purpose) {
        try {
          const row = db.prepare(
            `SELECT * FROM ${q(tables.verificationTokens)} WHERE "token_hash" = ? AND "purpose" = ?`
          ).get((0, import_adapters.assertStrictString)(tokenHash, "tokenHash"), (0, import_adapters.assertStrictString)(purpose, "purpose"));
          return row ? (0, import_adapters.mapVerificationTokenRow)(row) : null;
        } catch (err) {
          wrapSqliteError(err, "verificationTokens.findByTokenHash");
        }
      },
      consumeByTokenHash(tokenHash, purpose, now) {
        const nowIso = now.toISOString();
        const safeHash = (0, import_adapters.assertStrictString)(tokenHash, "tokenHash");
        const safePurpose = (0, import_adapters.assertStrictString)(purpose, "purpose");
        try {
          const res = db.prepare(
            `UPDATE ${q(tables.verificationTokens)}
               SET "consumed_at" = ?
               WHERE "token_hash" = ? AND "purpose" = ? AND "consumed_at" IS NULL AND "expires_at" > ?`
          ).run(nowIso, safeHash, safePurpose, nowIso);
          if (changesCount(res) !== 1) return null;
          const row = db.prepare(
            `SELECT * FROM ${q(tables.verificationTokens)} WHERE "token_hash" = ? AND "purpose" = ?`
          ).get(safeHash, safePurpose);
          return row ? (0, import_adapters.mapVerificationTokenRow)(row) : null;
        } catch (err) {
          wrapSqliteError(err, "verificationTokens.consumeByTokenHash");
        }
      },
      deleteByUserAndPurpose(userId, purpose) {
        try {
          const res = db.prepare(
            `DELETE FROM ${q(tables.verificationTokens)} WHERE "user_id" = ? AND "purpose" = ?`
          ).run((0, import_adapters.assertStrictString)(userId, "userId"), (0, import_adapters.assertStrictString)(purpose, "purpose"));
          return changesCount(res);
        } catch (err) {
          wrapSqliteError(err, "verificationTokens.deleteByUserAndPurpose");
        }
      },
      deleteExpired(now) {
        const nowIso = now.toISOString();
        try {
          const res = db.prepare(
            `DELETE FROM ${q(tables.verificationTokens)} WHERE "consumed_at" IS NOT NULL OR "expires_at" <= ?`
          ).run(nowIso);
          return changesCount(res);
        } catch (err) {
          wrapSqliteError(err, "verificationTokens.deleteExpired");
        }
      }
    }
  };
  return adapter;
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  createSqliteAdapter
});
//# sourceMappingURL=index.cjs.map
