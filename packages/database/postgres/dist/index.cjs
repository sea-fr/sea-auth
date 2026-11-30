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
  createPostgresAdapter: () => createPostgresAdapter
});
module.exports = __toCommonJS(index_exports);
var import_adapters = require("@sea-auth/adapters");
var import_sea_auth = require("sea-auth");
function isPgUniqueViolation(err) {
  if (!err || typeof err !== "object") return false;
  return err.code === "23505";
}
function wrapPgError(err, context) {
  if (err instanceof import_sea_auth.SeaAuthError) throw err;
  if (isPgUniqueViolation(err)) {
    throw new import_sea_auth.SeaAuthDatabaseError("DATABASE_CONFLICT", `${context}: unique constraint violation.`, {
      cause: err
    });
  }
  throw new import_sea_auth.SeaAuthDatabaseError("DATABASE_QUERY_FAILED", `${context} failed.`, {
    cause: err
  });
}
function createRepositories(client, tables) {
  const q = (id) => `"${id}"`;
  return {
    users: {
      async create(input) {
        const now = /* @__PURE__ */ new Date();
        try {
          const res = await client.query(
            `INSERT INTO ${q(tables.users)} ("id", "email", "email_verified", "name", "password_hash", "password_updated_at", "metadata", "created_at", "updated_at")
             VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9)
             RETURNING *`,
            [
              (0, import_adapters.assertStrictString)(input.id, "id"),
              (0, import_adapters.assertStrictString)(input.email, "email"),
              input.emailVerified,
              input.name,
              input.passwordHash,
              input.passwordUpdatedAt,
              (0, import_adapters.serializeJsonColumn)(input.metadata),
              now,
              now
            ]
          );
          const row = res.rows[0];
          if (!row) {
            throw new import_sea_auth.SeaAuthDatabaseError("DATABASE_QUERY_FAILED", "PostgreSQL INSERT returned no user row.");
          }
          return (0, import_adapters.mapUserRow)(row);
        } catch (err) {
          wrapPgError(err, "postgres.users.create");
        }
      },
      async findById(id) {
        try {
          const res = await client.query(
            `SELECT * FROM ${q(tables.users)} WHERE "id" = $1 LIMIT 1`,
            [(0, import_adapters.assertStrictString)(id, "id")]
          );
          return res.rows[0] ? (0, import_adapters.mapUserRow)(res.rows[0]) : null;
        } catch (err) {
          wrapPgError(err, "postgres.users.findById");
        }
      },
      async findByEmail(normalizedEmail) {
        try {
          const res = await client.query(
            `SELECT * FROM ${q(tables.users)} WHERE "email" = $1 LIMIT 1`,
            [(0, import_adapters.assertStrictString)(normalizedEmail, "email")]
          );
          return res.rows[0] ? (0, import_adapters.mapUserRow)(res.rows[0]) : null;
        } catch (err) {
          wrapPgError(err, "postgres.users.findByEmail");
        }
      },
      async update(id, data) {
        const sets = [];
        const params = [];
        const add = (col, val, cast = "") => {
          params.push(val);
          sets.push(`"${col}" = $${params.length}${cast}`);
        };
        if (data.email !== void 0) add("email", (0, import_adapters.assertStrictString)(data.email, "email"));
        if (data.emailVerified !== void 0) add("email_verified", data.emailVerified);
        if (data.name !== void 0) add("name", data.name);
        if (data.passwordHash !== void 0) add("password_hash", data.passwordHash);
        if (data.passwordUpdatedAt !== void 0) add("password_updated_at", data.passwordUpdatedAt);
        if (data.metadata !== void 0) add("metadata", (0, import_adapters.serializeJsonColumn)(data.metadata), "::jsonb");
        add("updated_at", /* @__PURE__ */ new Date());
        params.push((0, import_adapters.assertStrictString)(id, "id"));
        const idPlaceholder = `$${params.length}`;
        try {
          const res = await client.query(
            `UPDATE ${q(tables.users)} SET ${sets.join(", ")} WHERE "id" = ${idPlaceholder} RETURNING *`,
            params
          );
          return res.rows[0] ? (0, import_adapters.mapUserRow)(res.rows[0]) : null;
        } catch (err) {
          wrapPgError(err, "postgres.users.update");
        }
      },
      async delete(id) {
        try {
          const res = await client.query(
            `DELETE FROM ${q(tables.users)} WHERE "id" = $1`,
            [(0, import_adapters.assertStrictString)(id, "id")]
          );
          return (res.rowCount ?? 0) > 0;
        } catch (err) {
          wrapPgError(err, "postgres.users.delete");
        }
      }
    },
    sessions: {
      async create(input) {
        const now = /* @__PURE__ */ new Date();
        try {
          const res = await client.query(
            `INSERT INTO ${q(tables.sessions)} ("id", "user_id", "token_hash", "expires_at", "absolute_expires_at", "created_at", "last_active_at", "ip_address", "user_agent", "device", "metadata", "revoked_at")
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11::jsonb, NULL)
             RETURNING *`,
            [
              (0, import_adapters.assertStrictString)(input.id, "id"),
              (0, import_adapters.assertStrictString)(input.userId, "userId"),
              (0, import_adapters.assertStrictString)(input.tokenHash, "tokenHash"),
              input.expiresAt,
              input.absoluteExpiresAt,
              now,
              now,
              input.ipAddress ?? null,
              input.userAgent ?? null,
              (0, import_adapters.serializeJsonColumn)(input.device),
              (0, import_adapters.serializeJsonColumn)(input.metadata)
            ]
          );
          const row = res.rows[0];
          if (!row) {
            throw new import_sea_auth.SeaAuthDatabaseError("DATABASE_QUERY_FAILED", "PostgreSQL INSERT returned no session row.");
          }
          return (0, import_adapters.mapSessionRow)(row);
        } catch (err) {
          wrapPgError(err, "postgres.sessions.create");
        }
      },
      async findById(id) {
        try {
          const res = await client.query(
            `SELECT * FROM ${q(tables.sessions)} WHERE "id" = $1 LIMIT 1`,
            [(0, import_adapters.assertStrictString)(id, "id")]
          );
          return res.rows[0] ? (0, import_adapters.mapSessionRow)(res.rows[0]) : null;
        } catch (err) {
          wrapPgError(err, "postgres.sessions.findById");
        }
      },
      async findByTokenHash(tokenHash) {
        try {
          const res = await client.query(
            `SELECT * FROM ${q(tables.sessions)} WHERE "token_hash" = $1 LIMIT 1`,
            [(0, import_adapters.assertStrictString)(tokenHash, "tokenHash")]
          );
          return res.rows[0] ? (0, import_adapters.mapSessionRow)(res.rows[0]) : null;
        } catch (err) {
          wrapPgError(err, "postgres.sessions.findByTokenHash");
        }
      },
      async findByUserId(userId) {
        try {
          const res = await client.query(
            `SELECT * FROM ${q(tables.sessions)} WHERE "user_id" = $1 AND "revoked_at" IS NULL ORDER BY "created_at" ASC`,
            [(0, import_adapters.assertStrictString)(userId, "userId")]
          );
          return res.rows.map(import_adapters.mapSessionRow);
        } catch (err) {
          wrapPgError(err, "postgres.sessions.findByUserId");
        }
      },
      async update(id, data) {
        const sets = [];
        const params = [];
        const add = (col, val, cast = "") => {
          params.push(val);
          sets.push(`"${col}" = $${params.length}${cast}`);
        };
        if (data.tokenHash !== void 0) add("token_hash", (0, import_adapters.assertStrictString)(data.tokenHash, "tokenHash"));
        if (data.expiresAt !== void 0) add("expires_at", data.expiresAt);
        if (data.lastActiveAt !== void 0) add("last_active_at", data.lastActiveAt);
        if (data.ipAddress !== void 0) add("ip_address", data.ipAddress);
        if (data.userAgent !== void 0) add("user_agent", data.userAgent);
        if (data.device !== void 0) add("device", (0, import_adapters.serializeJsonColumn)(data.device), "::jsonb");
        if (data.revokedAt !== void 0) add("revoked_at", data.revokedAt);
        if (sets.length === 0) {
          const res = await client.query(
            `SELECT * FROM ${q(tables.sessions)} WHERE "id" = $1 LIMIT 1`,
            [(0, import_adapters.assertStrictString)(id, "id")]
          );
          return res.rows[0] ? (0, import_adapters.mapSessionRow)(res.rows[0]) : null;
        }
        params.push((0, import_adapters.assertStrictString)(id, "id"));
        const idPlaceholder = `$${params.length}`;
        try {
          const res = await client.query(
            `UPDATE ${q(tables.sessions)} SET ${sets.join(", ")} WHERE "id" = ${idPlaceholder} RETURNING *`,
            params
          );
          return res.rows[0] ? (0, import_adapters.mapSessionRow)(res.rows[0]) : null;
        } catch (err) {
          wrapPgError(err, "postgres.sessions.update");
        }
      },
      async delete(id) {
        try {
          const res = await client.query(
            `DELETE FROM ${q(tables.sessions)} WHERE "id" = $1`,
            [(0, import_adapters.assertStrictString)(id, "id")]
          );
          return (res.rowCount ?? 0) > 0;
        } catch (err) {
          wrapPgError(err, "postgres.sessions.delete");
        }
      },
      async deleteByUserId(userId, exceptSessionId) {
        try {
          if (exceptSessionId !== void 0) {
            const res2 = await client.query(
              `DELETE FROM ${q(tables.sessions)} WHERE "user_id" = $1 AND "id" <> $2`,
              [
                (0, import_adapters.assertStrictString)(userId, "userId"),
                (0, import_adapters.assertStrictString)(exceptSessionId, "exceptSessionId")
              ]
            );
            return res2.rowCount ?? 0;
          }
          const res = await client.query(
            `DELETE FROM ${q(tables.sessions)} WHERE "user_id" = $1`,
            [(0, import_adapters.assertStrictString)(userId, "userId")]
          );
          return res.rowCount ?? 0;
        } catch (err) {
          wrapPgError(err, "postgres.sessions.deleteByUserId");
        }
      },
      async deleteExpired(now) {
        try {
          const res = await client.query(
            `DELETE FROM ${q(tables.sessions)} WHERE "revoked_at" IS NOT NULL OR "expires_at" <= $1 OR "absolute_expires_at" <= $1`,
            [now]
          );
          return res.rowCount ?? 0;
        } catch (err) {
          wrapPgError(err, "postgres.sessions.deleteExpired");
        }
      }
    },
    verificationTokens: {
      async create(input) {
        const now = /* @__PURE__ */ new Date();
        try {
          const res = await client.query(
            `INSERT INTO ${q(tables.verificationTokens)} ("id", "user_id", "identifier", "purpose", "token_hash", "expires_at", "created_at", "consumed_at")
             VALUES ($1, $2, $3, $4, $5, $6, $7, NULL)
             RETURNING *`,
            [
              (0, import_adapters.assertStrictString)(input.id, "id"),
              (0, import_adapters.assertStrictString)(input.userId, "userId"),
              (0, import_adapters.assertStrictString)(input.identifier, "identifier"),
              (0, import_adapters.assertStrictString)(input.purpose, "purpose"),
              (0, import_adapters.assertStrictString)(input.tokenHash, "tokenHash"),
              input.expiresAt,
              now
            ]
          );
          const row = res.rows[0];
          if (!row) {
            throw new import_sea_auth.SeaAuthDatabaseError("DATABASE_QUERY_FAILED", "PostgreSQL INSERT returned no token row.");
          }
          return (0, import_adapters.mapVerificationTokenRow)(row);
        } catch (err) {
          wrapPgError(err, "postgres.verificationTokens.create");
        }
      },
      async findByTokenHash(tokenHash, purpose) {
        try {
          const res = await client.query(
            `SELECT * FROM ${q(tables.verificationTokens)} WHERE "token_hash" = $1 AND "purpose" = $2 LIMIT 1`,
            [(0, import_adapters.assertStrictString)(tokenHash, "tokenHash"), (0, import_adapters.assertStrictString)(purpose, "purpose")]
          );
          return res.rows[0] ? (0, import_adapters.mapVerificationTokenRow)(res.rows[0]) : null;
        } catch (err) {
          wrapPgError(err, "postgres.verificationTokens.findByTokenHash");
        }
      },
      async consumeByTokenHash(tokenHash, purpose, now) {
        try {
          const res = await client.query(
            `UPDATE ${q(tables.verificationTokens)}
             SET "consumed_at" = $1
             WHERE "token_hash" = $2 AND "purpose" = $3 AND "consumed_at" IS NULL AND "expires_at" > $1
             RETURNING *`,
            [
              now,
              (0, import_adapters.assertStrictString)(tokenHash, "tokenHash"),
              (0, import_adapters.assertStrictString)(purpose, "purpose")
            ]
          );
          return res.rows[0] ? (0, import_adapters.mapVerificationTokenRow)(res.rows[0]) : null;
        } catch (err) {
          wrapPgError(err, "postgres.verificationTokens.consumeByTokenHash");
        }
      },
      async deleteByUserAndPurpose(userId, purpose) {
        try {
          const res = await client.query(
            `DELETE FROM ${q(tables.verificationTokens)} WHERE "user_id" = $1 AND "purpose" = $2`,
            [(0, import_adapters.assertStrictString)(userId, "userId"), (0, import_adapters.assertStrictString)(purpose, "purpose")]
          );
          return res.rowCount ?? 0;
        } catch (err) {
          wrapPgError(err, "postgres.verificationTokens.deleteByUserAndPurpose");
        }
      },
      async deleteExpired(now) {
        try {
          const res = await client.query(
            `DELETE FROM ${q(tables.verificationTokens)} WHERE "consumed_at" IS NOT NULL OR "expires_at" <= $1`,
            [now]
          );
          return res.rowCount ?? 0;
        } catch (err) {
          wrapPgError(err, "postgres.verificationTokens.deleteExpired");
        }
      }
    }
  };
}
function createPostgresAdapter(pool, options = {}) {
  const tables = (0, import_adapters.resolveTableNames)(options);
  const repos = createRepositories(pool, tables);
  const migrations = new import_adapters.SqlMigrationRunner(
    {
      dialect: "postgres",
      async execute(sql, params) {
        await pool.query(sql, params);
      },
      async query(sql, params) {
        const res = await pool.query(sql, params);
        return res.rows;
      }
    },
    options
  );
  const adapter = {
    name: "@sea-auth/postgres",
    dialect: "postgres",
    supportsTransactions: true,
    migrations,
    ...repos,
    async connect() {
      if (options.autoMigrate) {
        await migrations.up();
      }
    },
    async disconnect() {
      await pool.end?.();
    },
    async healthCheck() {
      const started = Date.now();
      try {
        await pool.query("SELECT 1 AS ok");
        return { ok: true, latencyMs: Date.now() - started };
      } catch {
        return { ok: false, latencyMs: Date.now() - started };
      }
    },
    async transaction(fn) {
      const txClient = pool.connect ? await pool.connect() : pool;
      const txRepos = createRepositories(txClient, tables);
      const txAdapter = {
        ...adapter,
        ...txRepos
      };
      try {
        await txClient.query("BEGIN");
        const result = await fn(txAdapter);
        await txClient.query("COMMIT");
        return result;
      } catch (err) {
        try {
          await txClient.query("ROLLBACK");
        } catch {
        }
        throw err;
      } finally {
        if (txClient !== pool) {
          txClient.release?.();
        }
      }
    }
  };
  return adapter;
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  createPostgresAdapter
});
//# sourceMappingURL=index.cjs.map
