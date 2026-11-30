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
  createMySqlAdapter: () => createMySqlAdapter
});
module.exports = __toCommonJS(index_exports);
var import_adapters = require("@sea-auth/adapters");
var import_sea_auth = require("sea-auth");
function isMySqlDuplicateError(err) {
  if (!err || typeof err !== "object") return false;
  const candidate = err;
  return candidate.code === "ER_DUP_ENTRY" || candidate.errno === 1062;
}
function wrapMySqlError(err, context) {
  if (err instanceof import_sea_auth.SeaAuthError) throw err;
  if (isMySqlDuplicateError(err)) {
    throw new import_sea_auth.SeaAuthDatabaseError("DATABASE_CONFLICT", `${context}: duplicate entry violation.`, {
      cause: err
    });
  }
  throw new import_sea_auth.SeaAuthDatabaseError("DATABASE_QUERY_FAILED", `${context} failed.`, {
    cause: err
  });
}
function createRepositories(conn, tables) {
  const q = (id) => `\`${id}\``;
  return {
    users: {
      async create(input) {
        const now = /* @__PURE__ */ new Date();
        try {
          await conn.execute(
            `INSERT INTO ${q(tables.users)} (\`id\`, \`email\`, \`email_verified\`, \`name\`, \`password_hash\`, \`password_updated_at\`, \`metadata\`, \`created_at\`, \`updated_at\`)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            [
              (0, import_adapters.assertStrictString)(input.id, "id"),
              (0, import_adapters.assertStrictString)(input.email, "email"),
              input.emailVerified ? 1 : 0,
              input.name,
              input.passwordHash,
              input.passwordUpdatedAt,
              (0, import_adapters.serializeJsonColumn)(input.metadata),
              now,
              now
            ]
          );
          const [rows] = await conn.execute(
            `SELECT * FROM ${q(tables.users)} WHERE \`id\` = ? LIMIT 1`,
            [input.id]
          );
          if (!rows[0]) {
            throw new import_sea_auth.SeaAuthDatabaseError("DATABASE_QUERY_FAILED", "Inserted MySQL user row could not be read.");
          }
          return (0, import_adapters.mapUserRow)(rows[0]);
        } catch (err) {
          wrapMySqlError(err, "mysql.users.create");
        }
      },
      async findById(id) {
        try {
          const [rows] = await conn.execute(
            `SELECT * FROM ${q(tables.users)} WHERE \`id\` = ? LIMIT 1`,
            [(0, import_adapters.assertStrictString)(id, "id")]
          );
          return rows[0] ? (0, import_adapters.mapUserRow)(rows[0]) : null;
        } catch (err) {
          wrapMySqlError(err, "mysql.users.findById");
        }
      },
      async findByEmail(normalizedEmail) {
        try {
          const [rows] = await conn.execute(
            `SELECT * FROM ${q(tables.users)} WHERE \`email\` = ? LIMIT 1`,
            [(0, import_adapters.assertStrictString)(normalizedEmail, "email")]
          );
          return rows[0] ? (0, import_adapters.mapUserRow)(rows[0]) : null;
        } catch (err) {
          wrapMySqlError(err, "mysql.users.findByEmail");
        }
      },
      async update(id, data) {
        const sets = [];
        const params = [];
        if (data.email !== void 0) {
          sets.push("`email` = ?");
          params.push((0, import_adapters.assertStrictString)(data.email, "email"));
        }
        if (data.emailVerified !== void 0) {
          sets.push("`email_verified` = ?");
          params.push(data.emailVerified ? 1 : 0);
        }
        if (data.name !== void 0) {
          sets.push("`name` = ?");
          params.push(data.name);
        }
        if (data.passwordHash !== void 0) {
          sets.push("`password_hash` = ?");
          params.push(data.passwordHash);
        }
        if (data.passwordUpdatedAt !== void 0) {
          sets.push("`password_updated_at` = ?");
          params.push(data.passwordUpdatedAt);
        }
        if (data.metadata !== void 0) {
          sets.push("`metadata` = ?");
          params.push((0, import_adapters.serializeJsonColumn)(data.metadata));
        }
        sets.push("`updated_at` = ?");
        params.push(/* @__PURE__ */ new Date());
        params.push((0, import_adapters.assertStrictString)(id, "id"));
        try {
          const [header] = await conn.execute(
            `UPDATE ${q(tables.users)} SET ${sets.join(", ")} WHERE \`id\` = ?`,
            params
          );
          if (header.affectedRows === 0) return null;
          const [rows] = await conn.execute(
            `SELECT * FROM ${q(tables.users)} WHERE \`id\` = ? LIMIT 1`,
            [id]
          );
          return rows[0] ? (0, import_adapters.mapUserRow)(rows[0]) : null;
        } catch (err) {
          wrapMySqlError(err, "mysql.users.update");
        }
      },
      async delete(id) {
        try {
          const [header] = await conn.execute(
            `DELETE FROM ${q(tables.users)} WHERE \`id\` = ?`,
            [(0, import_adapters.assertStrictString)(id, "id")]
          );
          return header.affectedRows > 0;
        } catch (err) {
          wrapMySqlError(err, "mysql.users.delete");
        }
      }
    },
    sessions: {
      async create(input) {
        const now = /* @__PURE__ */ new Date();
        try {
          await conn.execute(
            `INSERT INTO ${q(tables.sessions)} (\`id\`, \`user_id\`, \`token_hash\`, \`expires_at\`, \`absolute_expires_at\`, \`created_at\`, \`last_active_at\`, \`ip_address\`, \`user_agent\`, \`device\`, \`metadata\`, \`revoked_at\`)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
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
          const [rows] = await conn.execute(
            `SELECT * FROM ${q(tables.sessions)} WHERE \`id\` = ? LIMIT 1`,
            [input.id]
          );
          if (!rows[0]) {
            throw new import_sea_auth.SeaAuthDatabaseError("DATABASE_QUERY_FAILED", "Inserted MySQL session row could not be read.");
          }
          return (0, import_adapters.mapSessionRow)(rows[0]);
        } catch (err) {
          wrapMySqlError(err, "mysql.sessions.create");
        }
      },
      async findById(id) {
        try {
          const [rows] = await conn.execute(
            `SELECT * FROM ${q(tables.sessions)} WHERE \`id\` = ? LIMIT 1`,
            [(0, import_adapters.assertStrictString)(id, "id")]
          );
          return rows[0] ? (0, import_adapters.mapSessionRow)(rows[0]) : null;
        } catch (err) {
          wrapMySqlError(err, "mysql.sessions.findById");
        }
      },
      async findByTokenHash(tokenHash) {
        try {
          const [rows] = await conn.execute(
            `SELECT * FROM ${q(tables.sessions)} WHERE \`token_hash\` = ? LIMIT 1`,
            [(0, import_adapters.assertStrictString)(tokenHash, "tokenHash")]
          );
          return rows[0] ? (0, import_adapters.mapSessionRow)(rows[0]) : null;
        } catch (err) {
          wrapMySqlError(err, "mysql.sessions.findByTokenHash");
        }
      },
      async findByUserId(userId) {
        try {
          const [rows] = await conn.execute(
            `SELECT * FROM ${q(tables.sessions)} WHERE \`user_id\` = ? AND \`revoked_at\` IS NULL ORDER BY \`created_at\` ASC`,
            [(0, import_adapters.assertStrictString)(userId, "userId")]
          );
          return rows.map(import_adapters.mapSessionRow);
        } catch (err) {
          wrapMySqlError(err, "mysql.sessions.findByUserId");
        }
      },
      async update(id, data) {
        const sets = [];
        const params = [];
        if (data.tokenHash !== void 0) {
          sets.push("`token_hash` = ?");
          params.push((0, import_adapters.assertStrictString)(data.tokenHash, "tokenHash"));
        }
        if (data.expiresAt !== void 0) {
          sets.push("`expires_at` = ?");
          params.push(data.expiresAt);
        }
        if (data.lastActiveAt !== void 0) {
          sets.push("`last_active_at` = ?");
          params.push(data.lastActiveAt);
        }
        if (data.ipAddress !== void 0) {
          sets.push("`ip_address` = ?");
          params.push(data.ipAddress);
        }
        if (data.userAgent !== void 0) {
          sets.push("`user_agent` = ?");
          params.push(data.userAgent);
        }
        if (data.device !== void 0) {
          sets.push("`device` = ?");
          params.push((0, import_adapters.serializeJsonColumn)(data.device));
        }
        if (data.revokedAt !== void 0) {
          sets.push("`revoked_at` = ?");
          params.push(data.revokedAt);
        }
        if (sets.length === 0) {
          const [rows] = await conn.execute(
            `SELECT * FROM ${q(tables.sessions)} WHERE \`id\` = ? LIMIT 1`,
            [(0, import_adapters.assertStrictString)(id, "id")]
          );
          return rows[0] ? (0, import_adapters.mapSessionRow)(rows[0]) : null;
        }
        params.push((0, import_adapters.assertStrictString)(id, "id"));
        try {
          const [header] = await conn.execute(
            `UPDATE ${q(tables.sessions)} SET ${sets.join(", ")} WHERE \`id\` = ?`,
            params
          );
          if (header.affectedRows === 0) return null;
          const [rows] = await conn.execute(
            `SELECT * FROM ${q(tables.sessions)} WHERE \`id\` = ? LIMIT 1`,
            [id]
          );
          return rows[0] ? (0, import_adapters.mapSessionRow)(rows[0]) : null;
        } catch (err) {
          wrapMySqlError(err, "mysql.sessions.update");
        }
      },
      async delete(id) {
        try {
          const [header] = await conn.execute(
            `DELETE FROM ${q(tables.sessions)} WHERE \`id\` = ?`,
            [(0, import_adapters.assertStrictString)(id, "id")]
          );
          return header.affectedRows > 0;
        } catch (err) {
          wrapMySqlError(err, "mysql.sessions.delete");
        }
      },
      async deleteByUserId(userId, exceptSessionId) {
        try {
          if (exceptSessionId !== void 0) {
            const [header2] = await conn.execute(
              `DELETE FROM ${q(tables.sessions)} WHERE \`user_id\` = ? AND \`id\` <> ?`,
              [
                (0, import_adapters.assertStrictString)(userId, "userId"),
                (0, import_adapters.assertStrictString)(exceptSessionId, "exceptSessionId")
              ]
            );
            return header2.affectedRows;
          }
          const [header] = await conn.execute(
            `DELETE FROM ${q(tables.sessions)} WHERE \`user_id\` = ?`,
            [(0, import_adapters.assertStrictString)(userId, "userId")]
          );
          return header.affectedRows;
        } catch (err) {
          wrapMySqlError(err, "mysql.sessions.deleteByUserId");
        }
      },
      async deleteExpired(now) {
        try {
          const [header] = await conn.execute(
            `DELETE FROM ${q(tables.sessions)} WHERE \`revoked_at\` IS NOT NULL OR \`expires_at\` <= ? OR \`absolute_expires_at\` <= ?`,
            [now, now]
          );
          return header.affectedRows;
        } catch (err) {
          wrapMySqlError(err, "mysql.sessions.deleteExpired");
        }
      }
    },
    verificationTokens: {
      async create(input) {
        const now = /* @__PURE__ */ new Date();
        try {
          await conn.execute(
            `INSERT INTO ${q(tables.verificationTokens)} (\`id\`, \`user_id\`, \`identifier\`, \`purpose\`, \`token_hash\`, \`expires_at\`, \`created_at\`, \`consumed_at\`)
             VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`,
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
          const [rows] = await conn.execute(
            `SELECT * FROM ${q(tables.verificationTokens)} WHERE \`id\` = ? LIMIT 1`,
            [input.id]
          );
          if (!rows[0]) {
            throw new import_sea_auth.SeaAuthDatabaseError("DATABASE_QUERY_FAILED", "Inserted MySQL token row could not be read.");
          }
          return (0, import_adapters.mapVerificationTokenRow)(rows[0]);
        } catch (err) {
          wrapMySqlError(err, "mysql.verificationTokens.create");
        }
      },
      async findByTokenHash(tokenHash, purpose) {
        try {
          const [rows] = await conn.execute(
            `SELECT * FROM ${q(tables.verificationTokens)} WHERE \`token_hash\` = ? AND \`purpose\` = ? LIMIT 1`,
            [(0, import_adapters.assertStrictString)(tokenHash, "tokenHash"), (0, import_adapters.assertStrictString)(purpose, "purpose")]
          );
          return rows[0] ? (0, import_adapters.mapVerificationTokenRow)(rows[0]) : null;
        } catch (err) {
          wrapMySqlError(err, "mysql.verificationTokens.findByTokenHash");
        }
      },
      async consumeByTokenHash(tokenHash, purpose, now) {
        const safeHash = (0, import_adapters.assertStrictString)(tokenHash, "tokenHash");
        const safePurpose = (0, import_adapters.assertStrictString)(purpose, "purpose");
        try {
          const [header] = await conn.execute(
            `UPDATE ${q(tables.verificationTokens)}
             SET \`consumed_at\` = ?
             WHERE \`token_hash\` = ? AND \`purpose\` = ? AND \`consumed_at\` IS NULL AND \`expires_at\` > ?`,
            [now, safeHash, safePurpose, now]
          );
          if (header.affectedRows !== 1) return null;
          const [rows] = await conn.execute(
            `SELECT * FROM ${q(tables.verificationTokens)} WHERE \`token_hash\` = ? AND \`purpose\` = ? LIMIT 1`,
            [safeHash, safePurpose]
          );
          return rows[0] ? (0, import_adapters.mapVerificationTokenRow)(rows[0]) : null;
        } catch (err) {
          wrapMySqlError(err, "mysql.verificationTokens.consumeByTokenHash");
        }
      },
      async deleteByUserAndPurpose(userId, purpose) {
        try {
          const [header] = await conn.execute(
            `DELETE FROM ${q(tables.verificationTokens)} WHERE \`user_id\` = ? AND \`purpose\` = ?`,
            [(0, import_adapters.assertStrictString)(userId, "userId"), (0, import_adapters.assertStrictString)(purpose, "purpose")]
          );
          return header.affectedRows;
        } catch (err) {
          wrapMySqlError(err, "mysql.verificationTokens.deleteByUserAndPurpose");
        }
      },
      async deleteExpired(now) {
        try {
          const [header] = await conn.execute(
            `DELETE FROM ${q(tables.verificationTokens)} WHERE \`consumed_at\` IS NOT NULL OR \`expires_at\` <= ?`,
            [now]
          );
          return header.affectedRows;
        } catch (err) {
          wrapMySqlError(err, "mysql.verificationTokens.deleteExpired");
        }
      }
    }
  };
}
function createMySqlAdapter(pool, options = {}) {
  const tables = (0, import_adapters.resolveTableNames)(options);
  const repos = createRepositories(pool, tables);
  const migrations = new import_adapters.SqlMigrationRunner(
    {
      dialect: "mysql",
      async execute(sql, params) {
        await pool.execute(sql, params);
      },
      async query(sql, params) {
        const [rows] = await pool.execute(sql, params);
        return rows;
      }
    },
    options
  );
  const adapter = {
    name: "@sea-auth/mysql",
    dialect: "mysql",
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
        await pool.execute("SELECT 1 AS ok");
        return { ok: true, latencyMs: Date.now() - started };
      } catch {
        return { ok: false, latencyMs: Date.now() - started };
      }
    },
    async transaction(fn) {
      const conn = pool.getConnection ? await pool.getConnection() : pool;
      const txRepos = createRepositories(conn, tables);
      const txAdapter = { ...adapter, ...txRepos };
      try {
        if (conn.beginTransaction) {
          await conn.beginTransaction();
        } else {
          await conn.execute("START TRANSACTION");
        }
        const result = await fn(txAdapter);
        if (conn.commit) {
          await conn.commit();
        } else {
          await conn.execute("COMMIT");
        }
        return result;
      } catch (err) {
        try {
          if (conn.rollback) {
            await conn.rollback();
          } else {
            await conn.execute("ROLLBACK");
          }
        } catch {
        }
        throw err;
      } finally {
        if (conn !== pool) {
          conn.release?.();
        }
      }
    }
  };
  return adapter;
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  createMySqlAdapter
});
//# sourceMappingURL=index.cjs.map
