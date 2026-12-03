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
  createLibSqlAdapter: () => createLibSqlAdapter
});
module.exports = __toCommonJS(index_exports);
var import_adapters = require("@sea-auth/adapters");
var import_sea_auth = require("sea-auth");
function isLibSqlUniqueConstraintError(err) {
  if (!err || typeof err !== "object") return false;
  const candidate = err;
  if (candidate.code === "SQLITE_CONSTRAINT_UNIQUE" || candidate.code === "SQLITE_CONSTRAINT" || candidate.errcode === 2067) {
    return true;
  }
  if (typeof candidate.message === "string" && /UNIQUE constraint failed|SQLITE_CONSTRAINT_UNIQUE/i.test(candidate.message)) {
    return true;
  }
  if (candidate.cause) {
    return isLibSqlUniqueConstraintError(candidate.cause);
  }
  return false;
}
function wrapLibSqlError(err, context) {
  if (err instanceof import_sea_auth.SeaAuthError) throw err;
  if (isLibSqlUniqueConstraintError(err)) {
    throw new import_sea_auth.SeaAuthDatabaseError("DATABASE_CONFLICT", `${context}: unique constraint violation.`, {
      cause: err
    });
  }
  throw new import_sea_auth.SeaAuthDatabaseError("DATABASE_QUERY_FAILED", `${context} failed.`, {
    cause: err
  });
}
function createRepositories(executor, tables) {
  const q = (id) => `"${id}"`;
  return {
    users: {
      async create(input) {
        const nowIso = (/* @__PURE__ */ new Date()).toISOString();
        const safeId = (0, import_adapters.assertStrictString)(input.id, "id");
        try {
          await executor.execute({
            sql: `INSERT INTO ${q(tables.users)} ("id", "email", "email_verified", "name", "password_hash", "password_updated_at", "metadata", "created_at", "updated_at")
                  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            args: [
              safeId,
              (0, import_adapters.assertStrictString)(input.email, "email"),
              input.emailVerified ? 1 : 0,
              input.name,
              input.passwordHash,
              input.passwordUpdatedAt ? input.passwordUpdatedAt.toISOString() : null,
              (0, import_adapters.serializeJsonColumn)(input.metadata),
              nowIso,
              nowIso
            ]
          });
          const res = await executor.execute({
            sql: `SELECT * FROM ${q(tables.users)} WHERE "id" = ? LIMIT 1`,
            args: [safeId]
          });
          const row = res.rows[0];
          if (!row) {
            throw new import_sea_auth.SeaAuthDatabaseError(
              "DATABASE_QUERY_FAILED",
              "libSQL INSERT completed but user row could not be read."
            );
          }
          return (0, import_adapters.mapUserRow)(row);
        } catch (err) {
          wrapLibSqlError(err, "libsql.users.create");
        }
      },
      async findById(id) {
        try {
          const res = await executor.execute({
            sql: `SELECT * FROM ${q(tables.users)} WHERE "id" = ? LIMIT 1`,
            args: [(0, import_adapters.assertStrictString)(id, "id")]
          });
          return res.rows[0] ? (0, import_adapters.mapUserRow)(res.rows[0]) : null;
        } catch (err) {
          wrapLibSqlError(err, "libsql.users.findById");
        }
      },
      async findByEmail(normalizedEmail) {
        try {
          const res = await executor.execute({
            sql: `SELECT * FROM ${q(tables.users)} WHERE "email" = ? LIMIT 1`,
            args: [(0, import_adapters.assertStrictString)(normalizedEmail, "email")]
          });
          return res.rows[0] ? (0, import_adapters.mapUserRow)(res.rows[0]) : null;
        } catch (err) {
          wrapLibSqlError(err, "libsql.users.findByEmail");
        }
      },
      async update(id, data) {
        const sets = [];
        const args = [];
        if (data.email !== void 0) {
          sets.push('"email" = ?');
          args.push((0, import_adapters.assertStrictString)(data.email, "email"));
        }
        if (data.emailVerified !== void 0) {
          sets.push('"email_verified" = ?');
          args.push(data.emailVerified ? 1 : 0);
        }
        if (data.name !== void 0) {
          sets.push('"name" = ?');
          args.push(data.name);
        }
        if (data.passwordHash !== void 0) {
          sets.push('"password_hash" = ?');
          args.push(data.passwordHash);
        }
        if (data.passwordUpdatedAt !== void 0) {
          sets.push('"password_updated_at" = ?');
          args.push(data.passwordUpdatedAt ? data.passwordUpdatedAt.toISOString() : null);
        }
        if (data.metadata !== void 0) {
          sets.push('"metadata" = ?');
          args.push((0, import_adapters.serializeJsonColumn)(data.metadata));
        }
        const safeId = (0, import_adapters.assertStrictString)(id, "id");
        sets.push('"updated_at" = ?');
        args.push((/* @__PURE__ */ new Date()).toISOString());
        args.push(safeId);
        try {
          const res = await executor.execute({
            sql: `UPDATE ${q(tables.users)} SET ${sets.join(", ")} WHERE "id" = ?`,
            args
          });
          if (res.rowsAffected === 0) return null;
          const lookup = await executor.execute({
            sql: `SELECT * FROM ${q(tables.users)} WHERE "id" = ? LIMIT 1`,
            args: [safeId]
          });
          return lookup.rows[0] ? (0, import_adapters.mapUserRow)(lookup.rows[0]) : null;
        } catch (err) {
          wrapLibSqlError(err, "libsql.users.update");
        }
      },
      async delete(id) {
        try {
          const res = await executor.execute({
            sql: `DELETE FROM ${q(tables.users)} WHERE "id" = ?`,
            args: [(0, import_adapters.assertStrictString)(id, "id")]
          });
          return res.rowsAffected > 0;
        } catch (err) {
          wrapLibSqlError(err, "libsql.users.delete");
        }
      }
    },
    sessions: {
      async create(input) {
        const nowIso = (/* @__PURE__ */ new Date()).toISOString();
        const safeId = (0, import_adapters.assertStrictString)(input.id, "id");
        try {
          await executor.execute({
            sql: `INSERT INTO ${q(tables.sessions)} ("id", "user_id", "token_hash", "expires_at", "absolute_expires_at", "created_at", "last_active_at", "ip_address", "user_agent", "device", "metadata", "revoked_at")
                  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
            args: [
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
            ]
          });
          const res = await executor.execute({
            sql: `SELECT * FROM ${q(tables.sessions)} WHERE "id" = ? LIMIT 1`,
            args: [safeId]
          });
          const row = res.rows[0];
          if (!row) {
            throw new import_sea_auth.SeaAuthDatabaseError(
              "DATABASE_QUERY_FAILED",
              "libSQL INSERT completed but session row could not be read."
            );
          }
          return (0, import_adapters.mapSessionRow)(row);
        } catch (err) {
          wrapLibSqlError(err, "libsql.sessions.create");
        }
      },
      async findById(id) {
        try {
          const res = await executor.execute({
            sql: `SELECT * FROM ${q(tables.sessions)} WHERE "id" = ? LIMIT 1`,
            args: [(0, import_adapters.assertStrictString)(id, "id")]
          });
          return res.rows[0] ? (0, import_adapters.mapSessionRow)(res.rows[0]) : null;
        } catch (err) {
          wrapLibSqlError(err, "libsql.sessions.findById");
        }
      },
      async findByTokenHash(tokenHash) {
        try {
          const res = await executor.execute({
            sql: `SELECT * FROM ${q(tables.sessions)} WHERE "token_hash" = ? LIMIT 1`,
            args: [(0, import_adapters.assertStrictString)(tokenHash, "tokenHash")]
          });
          return res.rows[0] ? (0, import_adapters.mapSessionRow)(res.rows[0]) : null;
        } catch (err) {
          wrapLibSqlError(err, "libsql.sessions.findByTokenHash");
        }
      },
      async findByUserId(userId) {
        try {
          const res = await executor.execute({
            sql: `SELECT * FROM ${q(tables.sessions)} WHERE "user_id" = ? AND "revoked_at" IS NULL ORDER BY "created_at" ASC`,
            args: [(0, import_adapters.assertStrictString)(userId, "userId")]
          });
          return res.rows.map(import_adapters.mapSessionRow);
        } catch (err) {
          wrapLibSqlError(err, "libsql.sessions.findByUserId");
        }
      },
      async update(id, data) {
        const sets = [];
        const args = [];
        if (data.tokenHash !== void 0) {
          sets.push('"token_hash" = ?');
          args.push((0, import_adapters.assertStrictString)(data.tokenHash, "tokenHash"));
        }
        if (data.expiresAt !== void 0) {
          sets.push('"expires_at" = ?');
          args.push(data.expiresAt.toISOString());
        }
        if (data.lastActiveAt !== void 0) {
          sets.push('"last_active_at" = ?');
          args.push(data.lastActiveAt.toISOString());
        }
        if (data.ipAddress !== void 0) {
          sets.push('"ip_address" = ?');
          args.push(data.ipAddress);
        }
        if (data.userAgent !== void 0) {
          sets.push('"user_agent" = ?');
          args.push(data.userAgent);
        }
        if (data.device !== void 0) {
          sets.push('"device" = ?');
          args.push((0, import_adapters.serializeJsonColumn)(data.device));
        }
        if (data.revokedAt !== void 0) {
          sets.push('"revoked_at" = ?');
          args.push(data.revokedAt ? data.revokedAt.toISOString() : null);
        }
        const safeId = (0, import_adapters.assertStrictString)(id, "id");
        if (sets.length === 0) {
          const lookup = await executor.execute({
            sql: `SELECT * FROM ${q(tables.sessions)} WHERE "id" = ? LIMIT 1`,
            args: [safeId]
          });
          return lookup.rows[0] ? (0, import_adapters.mapSessionRow)(lookup.rows[0]) : null;
        }
        args.push(safeId);
        try {
          const res = await executor.execute({
            sql: `UPDATE ${q(tables.sessions)} SET ${sets.join(", ")} WHERE "id" = ?`,
            args
          });
          if (res.rowsAffected === 0) return null;
          const lookup = await executor.execute({
            sql: `SELECT * FROM ${q(tables.sessions)} WHERE "id" = ? LIMIT 1`,
            args: [safeId]
          });
          return lookup.rows[0] ? (0, import_adapters.mapSessionRow)(lookup.rows[0]) : null;
        } catch (err) {
          wrapLibSqlError(err, "libsql.sessions.update");
        }
      },
      async delete(id) {
        try {
          const res = await executor.execute({
            sql: `DELETE FROM ${q(tables.sessions)} WHERE "id" = ?`,
            args: [(0, import_adapters.assertStrictString)(id, "id")]
          });
          return res.rowsAffected > 0;
        } catch (err) {
          wrapLibSqlError(err, "libsql.sessions.delete");
        }
      },
      async deleteByUserId(userId, exceptSessionId) {
        try {
          if (exceptSessionId !== void 0) {
            const res2 = await executor.execute({
              sql: `DELETE FROM ${q(tables.sessions)} WHERE "user_id" = ? AND "id" != ?`,
              args: [
                (0, import_adapters.assertStrictString)(userId, "userId"),
                (0, import_adapters.assertStrictString)(exceptSessionId, "exceptSessionId")
              ]
            });
            return res2.rowsAffected;
          }
          const res = await executor.execute({
            sql: `DELETE FROM ${q(tables.sessions)} WHERE "user_id" = ?`,
            args: [(0, import_adapters.assertStrictString)(userId, "userId")]
          });
          return res.rowsAffected;
        } catch (err) {
          wrapLibSqlError(err, "libsql.sessions.deleteByUserId");
        }
      },
      async deleteExpired(now) {
        const nowIso = now.toISOString();
        try {
          const res = await executor.execute({
            sql: `DELETE FROM ${q(tables.sessions)} WHERE "revoked_at" IS NOT NULL OR "expires_at" <= ? OR "absolute_expires_at" <= ?`,
            args: [nowIso, nowIso]
          });
          return res.rowsAffected;
        } catch (err) {
          wrapLibSqlError(err, "libsql.sessions.deleteExpired");
        }
      }
    },
    verificationTokens: {
      async create(input) {
        const nowIso = (/* @__PURE__ */ new Date()).toISOString();
        const safeId = (0, import_adapters.assertStrictString)(input.id, "id");
        try {
          await executor.execute({
            sql: `INSERT INTO ${q(tables.verificationTokens)} ("id", "user_id", "identifier", "purpose", "token_hash", "expires_at", "created_at", "consumed_at")
                  VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`,
            args: [
              safeId,
              (0, import_adapters.assertStrictString)(input.userId, "userId"),
              (0, import_adapters.assertStrictString)(input.identifier, "identifier"),
              (0, import_adapters.assertStrictString)(input.purpose, "purpose"),
              (0, import_adapters.assertStrictString)(input.tokenHash, "tokenHash"),
              input.expiresAt.toISOString(),
              nowIso
            ]
          });
          const res = await executor.execute({
            sql: `SELECT * FROM ${q(tables.verificationTokens)} WHERE "id" = ? LIMIT 1`,
            args: [safeId]
          });
          const row = res.rows[0];
          if (!row) {
            throw new import_sea_auth.SeaAuthDatabaseError(
              "DATABASE_QUERY_FAILED",
              "libSQL INSERT completed but verification token row could not be read."
            );
          }
          return (0, import_adapters.mapVerificationTokenRow)(row);
        } catch (err) {
          wrapLibSqlError(err, "libsql.verificationTokens.create");
        }
      },
      async findByTokenHash(tokenHash, purpose) {
        try {
          const res = await executor.execute({
            sql: `SELECT * FROM ${q(tables.verificationTokens)} WHERE "token_hash" = ? AND "purpose" = ? LIMIT 1`,
            args: [
              (0, import_adapters.assertStrictString)(tokenHash, "tokenHash"),
              (0, import_adapters.assertStrictString)(purpose, "purpose")
            ]
          });
          return res.rows[0] ? (0, import_adapters.mapVerificationTokenRow)(res.rows[0]) : null;
        } catch (err) {
          wrapLibSqlError(err, "libsql.verificationTokens.findByTokenHash");
        }
      },
      async consumeByTokenHash(tokenHash, purpose, now) {
        const nowIso = now.toISOString();
        const safeHash = (0, import_adapters.assertStrictString)(tokenHash, "tokenHash");
        const safePurpose = (0, import_adapters.assertStrictString)(purpose, "purpose");
        try {
          const res = await executor.execute({
            sql: `UPDATE ${q(tables.verificationTokens)}
                  SET "consumed_at" = ?
                  WHERE "token_hash" = ? AND "purpose" = ? AND "consumed_at" IS NULL AND "expires_at" > ?`,
            args: [nowIso, safeHash, safePurpose, nowIso]
          });
          if (res.rowsAffected !== 1) return null;
          const lookup = await executor.execute({
            sql: `SELECT * FROM ${q(tables.verificationTokens)} WHERE "token_hash" = ? AND "purpose" = ? LIMIT 1`,
            args: [safeHash, safePurpose]
          });
          return lookup.rows[0] ? (0, import_adapters.mapVerificationTokenRow)(lookup.rows[0]) : null;
        } catch (err) {
          wrapLibSqlError(err, "libsql.verificationTokens.consumeByTokenHash");
        }
      },
      async deleteByUserAndPurpose(userId, purpose) {
        try {
          const res = await executor.execute({
            sql: `DELETE FROM ${q(tables.verificationTokens)} WHERE "user_id" = ? AND "purpose" = ?`,
            args: [(0, import_adapters.assertStrictString)(userId, "userId"), (0, import_adapters.assertStrictString)(purpose, "purpose")]
          });
          return res.rowsAffected;
        } catch (err) {
          wrapLibSqlError(err, "libsql.verificationTokens.deleteByUserAndPurpose");
        }
      },
      async deleteExpired(now) {
        const nowIso = now.toISOString();
        try {
          const res = await executor.execute({
            sql: `DELETE FROM ${q(tables.verificationTokens)} WHERE "consumed_at" IS NOT NULL OR "expires_at" <= ?`,
            args: [nowIso]
          });
          return res.rowsAffected;
        } catch (err) {
          wrapLibSqlError(err, "libsql.verificationTokens.deleteExpired");
        }
      }
    }
  };
}
function createLibSqlAdapter(client, options = {}) {
  const tables = (0, import_adapters.resolveTableNames)(options);
  const enableForeignKeys = options.enableForeignKeys ?? true;
  const repos = createRepositories(client, tables);
  const migrations = new import_adapters.SqlMigrationRunner(
    {
      dialect: "sqlite",
      async execute(sql, params) {
        if (params && params.length > 0) {
          await client.execute({ sql, args: params });
          return;
        }
        await client.execute(sql);
      },
      async query(sql, params) {
        const res = await client.execute(
          params && params.length > 0 ? { sql, args: params } : sql
        );
        return res.rows;
      }
    },
    options
  );
  const supportsTransactions = typeof client.transaction === "function";
  const adapter = {
    name: "@sea-auth/libsql",
    dialect: "sqlite",
    supportsTransactions,
    migrations,
    ...repos,
    async sync() {
      if (typeof client.sync === "function") {
        await client.sync();
      }
    },
    async connect() {
      if (enableForeignKeys) {
        try {
          await client.execute("PRAGMA foreign_keys = ON;");
        } catch {
        }
      }
      if (options.autoMigrate) {
        await migrations.up();
      }
    },
    disconnect() {
      client.close?.();
    },
    async healthCheck() {
      const started = Date.now();
      try {
        await client.execute("SELECT 1 AS ok");
        return { ok: true, latencyMs: Date.now() - started };
      } catch {
        return { ok: false, latencyMs: Date.now() - started };
      }
    },
    async transaction(fn) {
      if (typeof client.transaction !== "function") {
        throw new import_sea_auth.SeaAuthDatabaseError(
          "DATABASE_QUERY_FAILED",
          "Configured libSQL client does not support interactive transactions."
        );
      }
      const tx = await client.transaction("write");
      const txRepos = createRepositories(tx, tables);
      const txAdapter = {
        ...adapter,
        ...txRepos
      };
      try {
        const result = await fn(txAdapter);
        await tx.commit();
        return result;
      } catch (err) {
        try {
          if (!tx.closed) {
            await tx.rollback();
          }
        } catch {
        }
        throw err;
      } finally {
        tx.close();
      }
    }
  };
  return adapter;
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  createLibSqlAdapter
});
//# sourceMappingURL=index.cjs.map
