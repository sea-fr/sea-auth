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
  drizzleAdapter: () => drizzleAdapter,
  executeDrizzleTransaction: () => executeDrizzleTransaction,
  generateDrizzleSchema: () => import_adapters3.generateDrizzleSchema,
  getDrizzleColumn: () => getDrizzleColumn,
  getDrizzleDialectCapabilities: () => getDrizzleDialectCapabilities,
  isDrizzleUniqueConstraintError: () => isDrizzleUniqueConstraintError,
  mergeDrizzleSchema: () => import_adapters3.mergeDrizzleSchema,
  resolveDrizzleMapping: () => resolveDrizzleMapping,
  wrapDrizzleError: () => wrapDrizzleError
});
module.exports = __toCommonJS(index_exports);

// src/adapter.ts
var import_adapters2 = require("@sea-auth/adapters");
var import_drizzle_orm = require("drizzle-orm");
var import_sea_auth4 = require("sea-auth");

// src/dialect/index.ts
function extractMySqlAffectedRows(result) {
  if (Array.isArray(result) && result.length > 0) {
    const header = result[0];
    if (typeof header?.affectedRows === "number") return header.affectedRows;
  }
  if (result && typeof result === "object") {
    const obj = result;
    if (typeof obj.affectedRows === "number") return obj.affectedRows;
    if (typeof obj.rowsAffected === "number") return obj.rowsAffected;
    if (typeof obj.changes === "number") return obj.changes;
    if (typeof obj.changes === "bigint") return Number(obj.changes);
  }
  return 0;
}
function extractGenericRowCount(result) {
  if (Array.isArray(result)) return result.length;
  if (result && typeof result === "object") {
    const obj = result;
    if (typeof obj.rowCount === "number") return obj.rowCount;
    if (typeof obj.changes === "number") return obj.changes;
    if (typeof obj.changes === "bigint") return Number(obj.changes);
    if (typeof obj.rowsAffected === "number") return obj.rowsAffected;
    if (typeof obj.affectedRows === "number") return obj.affectedRows;
  }
  return 0;
}
function getDrizzleDialectCapabilities(provider) {
  switch (provider) {
    case "postgres":
      return {
        provider: "postgres",
        supportsReturning: true,
        extractAffectedRows: extractGenericRowCount
      };
    case "sqlite":
      return {
        provider: "sqlite",
        supportsReturning: true,
        extractAffectedRows: extractGenericRowCount
      };
    case "mysql":
      return {
        provider: "mysql",
        supportsReturning: false,
        extractAffectedRows: extractMySqlAffectedRows
      };
  }
}

// src/errors/index.ts
var import_sea_auth = require("sea-auth");
function collectErrorChain(err, maxDepth = 4) {
  const chain = [];
  let current = err;
  let depth = 0;
  while (current && typeof current === "object" && depth < maxDepth) {
    const candidate = current;
    chain.push(candidate);
    current = candidate.cause;
    depth += 1;
  }
  return chain;
}
function isDrizzleUniqueConstraintError(err, provider) {
  const chain = collectErrorChain(err);
  for (const item of chain) {
    const code = item.code !== void 0 ? String(item.code) : "";
    const msg = item.message ?? "";
    if (provider === "postgres" && (code === "23505" || item.sqlState === "23505")) {
      return true;
    }
    if (provider === "mysql" && (code === "ER_DUP_ENTRY" || item.errno === 1062 || code === "1062" || /Duplicate entry/i.test(msg))) {
      return true;
    }
    if (provider === "sqlite" && (code === "SQLITE_CONSTRAINT_UNIQUE" || code === "SQLITE_CONSTRAINT_PRIMARYKEY" || item.errcode === 2067 || item.errcode === 1555 || /UNIQUE constraint failed|PRIMARY KEY constraint failed/i.test(msg))) {
      return true;
    }
  }
  return false;
}
function wrapDrizzleError(err, provider, context) {
  if (err instanceof import_sea_auth.SeaAuthError) {
    throw err;
  }
  if (isDrizzleUniqueConstraintError(err, provider)) {
    throw new import_sea_auth.SeaAuthDatabaseError(
      "DATABASE_CONFLICT",
      `drizzle(${provider}).${context}: unique constraint violation.`,
      { cause: err }
    );
  }
  throw new import_sea_auth.SeaAuthDatabaseError(
    "DATABASE_QUERY_FAILED",
    `drizzle(${provider}).${context} failed.`,
    { cause: err }
  );
}

// src/mapping/index.ts
var import_adapters = require("@sea-auth/adapters");
var import_sea_auth2 = require("sea-auth");
function isObjectRecord(value) {
  return value !== null && typeof value === "object";
}
function discoverTable(schema, candidates) {
  if (!schema) return void 0;
  for (const name of candidates) {
    const found = schema[name];
    if (isObjectRecord(found)) return found;
  }
  return void 0;
}
function assertTableHasMappedColumns(modelName, table, fieldMap) {
  const record = table;
  const missing = [];
  for (const canonicalKey of Object.keys(fieldMap)) {
    const targetCol = fieldMap[canonicalKey];
    const colValue = record[targetCol];
    if (colValue === void 0 || colValue === null || typeof colValue !== "object") {
      missing.push(`${canonicalKey} -> "${targetCol}"`);
    }
  }
  if (missing.length > 0) {
    throw new import_sea_auth2.SeaAuthConfigError(
      "CONFIG_INVALID",
      `Drizzle table for "${modelName}" is missing required mapped column(s): ${missing.join(", ")}.`
    );
  }
}
function getDrizzleColumn(table, fieldName, modelName) {
  const col = table[fieldName];
  if (!col || typeof col !== "object") {
    throw new import_sea_auth2.SeaAuthConfigError(
      "CONFIG_INVALID",
      `Drizzle column "${fieldName}" does not exist on mapped "${modelName}" table.`
    );
  }
  return col;
}
function resolveDrizzleMapping(options) {
  const fields = (0, import_adapters.resolveAllFieldMaps)(options.fields);
  const schema = options.schema;
  const explicit = options.tables;
  const user = explicit?.user ?? discoverTable(schema, ["user", "users", "seaAuthUsers"]);
  const session = explicit?.session ?? discoverTable(schema, ["session", "sessions", "seaAuthSessions"]);
  const verification = explicit?.verification ?? discoverTable(schema, [
    "verification",
    "verifications",
    "verificationToken",
    "verificationTokens",
    "seaAuthVerificationTokens"
  ]);
  const account = explicit?.account ?? discoverTable(schema, ["account", "accounts", "seaAuthAccounts"]);
  if (!user) {
    throw new import_sea_auth2.SeaAuthConfigError(
      "CONFIG_INVALID",
      'Drizzle adapter requires a mapped "user" table (pass `tables.user` or include `users`/`user` in `schema`).'
    );
  }
  if (!session) {
    throw new import_sea_auth2.SeaAuthConfigError(
      "CONFIG_INVALID",
      'Drizzle adapter requires a mapped "session" table (pass `tables.session` or include `sessions`/`session` in `schema`).'
    );
  }
  if (!verification) {
    throw new import_sea_auth2.SeaAuthConfigError(
      "CONFIG_INVALID",
      'Drizzle adapter requires a mapped "verification" table (pass `tables.verification` or include `verifications`/`verificationTokens` in `schema`).'
    );
  }
  assertTableHasMappedColumns("user", user, fields.user);
  assertTableHasMappedColumns("session", session, fields.session);
  assertTableHasMappedColumns("verification", verification, fields.verification);
  if (account) {
    assertTableHasMappedColumns("account", account, fields.account);
  }
  const custom = {};
  if (explicit) {
    for (const [key, tbl] of Object.entries(explicit)) {
      if (key !== "user" && key !== "session" && key !== "account" && key !== "verification" && isObjectRecord(tbl)) {
        custom[key] = tbl;
      }
    }
  }
  return {
    fields,
    tables: Object.freeze({
      user,
      session,
      verification,
      ...account !== void 0 ? { account } : {},
      custom: Object.freeze(custom)
    })
  };
}

// src/transaction/index.ts
var import_sea_auth3 = require("sea-auth");
async function executeDrizzleTransaction(db, provider, createTxAdapter, fn) {
  if (typeof db.transaction !== "function") {
    throw new import_sea_auth3.SeaAuthDatabaseError(
      "DATABASE_TRANSACTION_FAILED",
      `Drizzle ${provider} instance does not expose a native transaction() method. Refusing non-transactional fallback.`
    );
  }
  const runTx = db.transaction;
  try {
    return await runTx.call(db, async (txDb) => {
      const txAdapter = createTxAdapter(txDb);
      return await fn(txAdapter);
    });
  } catch (err) {
    if (err instanceof import_sea_auth3.SeaAuthError) {
      throw err;
    }
    const msg = err instanceof Error ? err.message : String(err);
    if (provider === "sqlite" && /cannot return a promise|async/i.test(msg)) {
      throw new import_sea_auth3.SeaAuthDatabaseError(
        "DATABASE_TRANSACTION_FAILED",
        "Synchronous Drizzle SQLite drivers do not allow async callbacks inside db.transaction(). Use an async SQLite driver (sqlite-proxy / libsql) for async transactions.",
        { cause: err }
      );
    }
    throw err;
  }
}

// src/adapter.ts
function asExecutable(db) {
  return db;
}
function createRepositories(rawDb, mapping, dialect) {
  const db = asExecutable(rawDb);
  const { tables, fields } = mapping;
  const provider = dialect.provider;
  const col = (table, fieldName, modelName) => getDrizzleColumn(table, fieldName, modelName);
  const userCol = (k) => col(tables.user, fields.user[k], "user");
  const sessionCol = (k) => col(tables.session, fields.session[k], "session");
  const tokenCol = (k) => col(tables.verification, fields.verification[k], "verification");
  const accountsRepo = tables.account ? (() => {
    const accountTable = tables.account;
    const acctCol = (k) => col(accountTable, fields.account[k], "account");
    return {
      async create(input) {
        const now = /* @__PURE__ */ new Date();
        const safeId = (0, import_adapters2.assertStrictString)(input.id, "id");
        const payload = (0, import_adapters2.mapCanonicalToExternal)(
          {
            id: safeId,
            userId: (0, import_adapters2.assertStrictString)(input.userId, "userId"),
            providerId: (0, import_adapters2.assertStrictString)(input.providerId, "providerId"),
            accountId: (0, import_adapters2.assertStrictString)(input.accountId, "accountId"),
            accessToken: input.accessToken ?? null,
            refreshToken: input.refreshToken ?? null,
            idToken: input.idToken ?? null,
            accessTokenExpiresAt: input.accessTokenExpiresAt ?? null,
            refreshTokenExpiresAt: input.refreshTokenExpiresAt ?? null,
            scope: input.scope ?? null,
            password: input.password ?? null,
            createdAt: now,
            updatedAt: now
          },
          fields.account
        );
        try {
          const query = db.insert(accountTable).values(payload);
          if (dialect.supportsReturning && typeof query.returning === "function") {
            const rows2 = await query.returning();
            const first2 = rows2[0];
            if (!first2) {
              throw new import_sea_auth4.SeaAuthDatabaseError(
                "DATABASE_QUERY_FAILED",
                "Drizzle account INSERT returned no row."
              );
            }
            return (0, import_adapters2.mapExternalToAccount)(first2, fields.account);
          }
          await query;
          const rows = await db.select().from(accountTable).where((0, import_drizzle_orm.eq)(acctCol("id"), safeId)).limit(1);
          const first = rows[0];
          if (!first) {
            throw new import_sea_auth4.SeaAuthDatabaseError(
              "DATABASE_QUERY_FAILED",
              "Inserted Drizzle account row could not be read."
            );
          }
          return (0, import_adapters2.mapExternalToAccount)(first, fields.account);
        } catch (err) {
          wrapDrizzleError(err, provider, "accounts.create");
        }
      },
      async findById(id) {
        try {
          const rows = await db.select().from(accountTable).where((0, import_drizzle_orm.eq)(acctCol("id"), (0, import_adapters2.assertStrictString)(id, "id"))).limit(1);
          return rows[0] ? (0, import_adapters2.mapExternalToAccount)(rows[0], fields.account) : null;
        } catch (err) {
          wrapDrizzleError(err, provider, "accounts.findById");
        }
      },
      async findByProviderAccount(providerId, accountId) {
        try {
          const rows = await db.select().from(accountTable).where(
            (0, import_drizzle_orm.and)(
              (0, import_drizzle_orm.eq)(acctCol("providerId"), (0, import_adapters2.assertStrictString)(providerId, "providerId")),
              (0, import_drizzle_orm.eq)(acctCol("accountId"), (0, import_adapters2.assertStrictString)(accountId, "accountId"))
            )
          ).limit(1);
          return rows[0] ? (0, import_adapters2.mapExternalToAccount)(rows[0], fields.account) : null;
        } catch (err) {
          wrapDrizzleError(err, provider, "accounts.findByProviderAccount");
        }
      },
      async findByUserId(userId) {
        try {
          const rows = await db.select().from(accountTable).where((0, import_drizzle_orm.eq)(acctCol("userId"), (0, import_adapters2.assertStrictString)(userId, "userId"))).orderBy((0, import_drizzle_orm.asc)(acctCol("createdAt")));
          return rows.map((row) => (0, import_adapters2.mapExternalToAccount)(row, fields.account));
        } catch (err) {
          wrapDrizzleError(err, provider, "accounts.findByUserId");
        }
      },
      async update(id, data) {
        const safeId = (0, import_adapters2.assertStrictString)(id, "id");
        const patch = (0, import_adapters2.mapCanonicalToExternal)(
          {
            accessToken: data.accessToken,
            refreshToken: data.refreshToken,
            idToken: data.idToken,
            accessTokenExpiresAt: data.accessTokenExpiresAt,
            refreshTokenExpiresAt: data.refreshTokenExpiresAt,
            scope: data.scope,
            password: data.password,
            updatedAt: /* @__PURE__ */ new Date()
          },
          fields.account
        );
        try {
          const query = db.update(accountTable).set(patch).where((0, import_drizzle_orm.eq)(acctCol("id"), safeId));
          if (dialect.supportsReturning && typeof query.returning === "function") {
            const rows2 = await query.returning();
            return rows2[0] ? (0, import_adapters2.mapExternalToAccount)(rows2[0], fields.account) : null;
          }
          const res = await query;
          if (dialect.extractAffectedRows(res) === 0) return null;
          const rows = await db.select().from(accountTable).where((0, import_drizzle_orm.eq)(acctCol("id"), safeId)).limit(1);
          return rows[0] ? (0, import_adapters2.mapExternalToAccount)(rows[0], fields.account) : null;
        } catch (err) {
          wrapDrizzleError(err, provider, "accounts.update");
        }
      },
      async delete(id) {
        try {
          const query = db.delete(accountTable).where((0, import_drizzle_orm.eq)(acctCol("id"), (0, import_adapters2.assertStrictString)(id, "id")));
          if (dialect.supportsReturning && typeof query.returning === "function") {
            const rows = await query.returning();
            return rows.length > 0;
          }
          const res = await query;
          return dialect.extractAffectedRows(res) > 0;
        } catch (err) {
          wrapDrizzleError(err, provider, "accounts.delete");
        }
      },
      async deleteByUserId(userId) {
        try {
          const query = db.delete(accountTable).where((0, import_drizzle_orm.eq)(acctCol("userId"), (0, import_adapters2.assertStrictString)(userId, "userId")));
          if (dialect.supportsReturning && typeof query.returning === "function") {
            const rows = await query.returning();
            return rows.length;
          }
          const res = await query;
          return dialect.extractAffectedRows(res);
        } catch (err) {
          wrapDrizzleError(err, provider, "accounts.deleteByUserId");
        }
      }
    };
  })() : void 0;
  return {
    users: {
      async create(input) {
        const now = /* @__PURE__ */ new Date();
        const safeId = (0, import_adapters2.assertStrictString)(input.id, "id");
        const payload = (0, import_adapters2.mapCanonicalToExternal)(
          {
            id: safeId,
            email: (0, import_adapters2.assertStrictString)(input.email, "email"),
            emailVerified: input.emailVerified,
            name: input.name,
            passwordHash: input.passwordHash,
            passwordUpdatedAt: input.passwordUpdatedAt,
            metadata: input.metadata ?? null,
            createdAt: now,
            updatedAt: now
          },
          fields.user
        );
        try {
          const query = db.insert(tables.user).values(payload);
          if (dialect.supportsReturning && typeof query.returning === "function") {
            const rows2 = await query.returning();
            const first2 = rows2[0];
            if (!first2) {
              throw new import_sea_auth4.SeaAuthDatabaseError(
                "DATABASE_QUERY_FAILED",
                "Drizzle user INSERT returned no row."
              );
            }
            return (0, import_adapters2.mapExternalToUser)(first2, fields.user);
          }
          await query;
          const rows = await db.select().from(tables.user).where((0, import_drizzle_orm.eq)(userCol("id"), safeId)).limit(1);
          const first = rows[0];
          if (!first) {
            throw new import_sea_auth4.SeaAuthDatabaseError(
              "DATABASE_QUERY_FAILED",
              "Inserted Drizzle user row could not be read."
            );
          }
          return (0, import_adapters2.mapExternalToUser)(first, fields.user);
        } catch (err) {
          wrapDrizzleError(err, provider, "users.create");
        }
      },
      async findById(id) {
        try {
          const rows = await db.select().from(tables.user).where((0, import_drizzle_orm.eq)(userCol("id"), (0, import_adapters2.assertStrictString)(id, "id"))).limit(1);
          return rows[0] ? (0, import_adapters2.mapExternalToUser)(rows[0], fields.user) : null;
        } catch (err) {
          wrapDrizzleError(err, provider, "users.findById");
        }
      },
      async findByEmail(normalizedEmail) {
        try {
          const rows = await db.select().from(tables.user).where((0, import_drizzle_orm.eq)(userCol("email"), (0, import_adapters2.assertStrictString)(normalizedEmail, "email"))).limit(1);
          return rows[0] ? (0, import_adapters2.mapExternalToUser)(rows[0], fields.user) : null;
        } catch (err) {
          wrapDrizzleError(err, provider, "users.findByEmail");
        }
      },
      async update(id, data) {
        const safeId = (0, import_adapters2.assertStrictString)(id, "id");
        const patch = (0, import_adapters2.mapCanonicalToExternal)(
          {
            email: data.email !== void 0 ? (0, import_adapters2.assertStrictString)(data.email, "email") : void 0,
            emailVerified: data.emailVerified,
            name: data.name,
            passwordHash: data.passwordHash,
            passwordUpdatedAt: data.passwordUpdatedAt,
            metadata: data.metadata,
            updatedAt: /* @__PURE__ */ new Date()
          },
          fields.user
        );
        try {
          const query = db.update(tables.user).set(patch).where((0, import_drizzle_orm.eq)(userCol("id"), safeId));
          if (dialect.supportsReturning && typeof query.returning === "function") {
            const rows2 = await query.returning();
            return rows2[0] ? (0, import_adapters2.mapExternalToUser)(rows2[0], fields.user) : null;
          }
          const res = await query;
          if (dialect.extractAffectedRows(res) === 0) return null;
          const rows = await db.select().from(tables.user).where((0, import_drizzle_orm.eq)(userCol("id"), safeId)).limit(1);
          return rows[0] ? (0, import_adapters2.mapExternalToUser)(rows[0], fields.user) : null;
        } catch (err) {
          wrapDrizzleError(err, provider, "users.update");
        }
      },
      async delete(id) {
        try {
          const query = db.delete(tables.user).where((0, import_drizzle_orm.eq)(userCol("id"), (0, import_adapters2.assertStrictString)(id, "id")));
          if (dialect.supportsReturning && typeof query.returning === "function") {
            const rows = await query.returning();
            return rows.length > 0;
          }
          const res = await query;
          return dialect.extractAffectedRows(res) > 0;
        } catch (err) {
          wrapDrizzleError(err, provider, "users.delete");
        }
      }
    },
    sessions: {
      async create(input) {
        const now = /* @__PURE__ */ new Date();
        const safeId = (0, import_adapters2.assertStrictString)(input.id, "id");
        const payload = (0, import_adapters2.mapCanonicalToExternal)(
          {
            id: safeId,
            userId: (0, import_adapters2.assertStrictString)(input.userId, "userId"),
            tokenHash: (0, import_adapters2.assertStrictString)(input.tokenHash, "tokenHash"),
            expiresAt: input.expiresAt,
            absoluteExpiresAt: input.absoluteExpiresAt,
            createdAt: now,
            lastActiveAt: now,
            ipAddress: input.ipAddress ?? null,
            userAgent: input.userAgent ?? null,
            device: input.device ?? null,
            metadata: input.metadata ?? null,
            revokedAt: null
          },
          fields.session
        );
        try {
          const query = db.insert(tables.session).values(payload);
          if (dialect.supportsReturning && typeof query.returning === "function") {
            const rows2 = await query.returning();
            const first2 = rows2[0];
            if (!first2) {
              throw new import_sea_auth4.SeaAuthDatabaseError(
                "DATABASE_QUERY_FAILED",
                "Drizzle session INSERT returned no row."
              );
            }
            return (0, import_adapters2.mapExternalToSession)(first2, fields.session);
          }
          await query;
          const rows = await db.select().from(tables.session).where((0, import_drizzle_orm.eq)(sessionCol("id"), safeId)).limit(1);
          const first = rows[0];
          if (!first) {
            throw new import_sea_auth4.SeaAuthDatabaseError(
              "DATABASE_QUERY_FAILED",
              "Inserted Drizzle session row could not be read."
            );
          }
          return (0, import_adapters2.mapExternalToSession)(first, fields.session);
        } catch (err) {
          wrapDrizzleError(err, provider, "sessions.create");
        }
      },
      async findById(id) {
        try {
          const rows = await db.select().from(tables.session).where((0, import_drizzle_orm.eq)(sessionCol("id"), (0, import_adapters2.assertStrictString)(id, "id"))).limit(1);
          return rows[0] ? (0, import_adapters2.mapExternalToSession)(rows[0], fields.session) : null;
        } catch (err) {
          wrapDrizzleError(err, provider, "sessions.findById");
        }
      },
      async findByTokenHash(tokenHash) {
        try {
          const rows = await db.select().from(tables.session).where((0, import_drizzle_orm.eq)(sessionCol("tokenHash"), (0, import_adapters2.assertStrictString)(tokenHash, "tokenHash"))).limit(1);
          return rows[0] ? (0, import_adapters2.mapExternalToSession)(rows[0], fields.session) : null;
        } catch (err) {
          wrapDrizzleError(err, provider, "sessions.findByTokenHash");
        }
      },
      async findByUserId(userId) {
        try {
          const rows = await db.select().from(tables.session).where(
            (0, import_drizzle_orm.and)(
              (0, import_drizzle_orm.eq)(sessionCol("userId"), (0, import_adapters2.assertStrictString)(userId, "userId")),
              (0, import_drizzle_orm.isNull)(sessionCol("revokedAt"))
            )
          ).orderBy((0, import_drizzle_orm.asc)(sessionCol("createdAt")));
          return rows.map((row) => (0, import_adapters2.mapExternalToSession)(row, fields.session));
        } catch (err) {
          wrapDrizzleError(err, provider, "sessions.findByUserId");
        }
      },
      async update(id, data) {
        const safeId = (0, import_adapters2.assertStrictString)(id, "id");
        const patch = (0, import_adapters2.mapCanonicalToExternal)(
          {
            tokenHash: data.tokenHash !== void 0 ? (0, import_adapters2.assertStrictString)(data.tokenHash, "tokenHash") : void 0,
            expiresAt: data.expiresAt,
            lastActiveAt: data.lastActiveAt,
            ipAddress: data.ipAddress,
            userAgent: data.userAgent,
            device: data.device,
            revokedAt: data.revokedAt
          },
          fields.session
        );
        if (Object.keys(patch).length === 0) {
          const rows = await db.select().from(tables.session).where((0, import_drizzle_orm.eq)(sessionCol("id"), safeId)).limit(1);
          return rows[0] ? (0, import_adapters2.mapExternalToSession)(rows[0], fields.session) : null;
        }
        try {
          const query = db.update(tables.session).set(patch).where((0, import_drizzle_orm.eq)(sessionCol("id"), safeId));
          if (dialect.supportsReturning && typeof query.returning === "function") {
            const rows2 = await query.returning();
            return rows2[0] ? (0, import_adapters2.mapExternalToSession)(rows2[0], fields.session) : null;
          }
          const res = await query;
          if (dialect.extractAffectedRows(res) === 0) return null;
          const rows = await db.select().from(tables.session).where((0, import_drizzle_orm.eq)(sessionCol("id"), safeId)).limit(1);
          return rows[0] ? (0, import_adapters2.mapExternalToSession)(rows[0], fields.session) : null;
        } catch (err) {
          wrapDrizzleError(err, provider, "sessions.update");
        }
      },
      async delete(id) {
        try {
          const query = db.delete(tables.session).where((0, import_drizzle_orm.eq)(sessionCol("id"), (0, import_adapters2.assertStrictString)(id, "id")));
          if (dialect.supportsReturning && typeof query.returning === "function") {
            const rows = await query.returning();
            return rows.length > 0;
          }
          const res = await query;
          return dialect.extractAffectedRows(res) > 0;
        } catch (err) {
          wrapDrizzleError(err, provider, "sessions.delete");
        }
      },
      async deleteByUserId(userId, exceptSessionId) {
        try {
          const safeUserId = (0, import_adapters2.assertStrictString)(userId, "userId");
          const condition = exceptSessionId !== void 0 ? (0, import_drizzle_orm.and)(
            (0, import_drizzle_orm.eq)(sessionCol("userId"), safeUserId),
            (0, import_drizzle_orm.ne)(sessionCol("id"), (0, import_adapters2.assertStrictString)(exceptSessionId, "exceptSessionId"))
          ) : (0, import_drizzle_orm.eq)(sessionCol("userId"), safeUserId);
          const query = db.delete(tables.session).where(condition);
          if (dialect.supportsReturning && typeof query.returning === "function") {
            const rows = await query.returning();
            return rows.length;
          }
          const res = await query;
          return dialect.extractAffectedRows(res);
        } catch (err) {
          wrapDrizzleError(err, provider, "sessions.deleteByUserId");
        }
      },
      async deleteExpired(now) {
        try {
          const condition = (0, import_drizzle_orm.or)(
            (0, import_drizzle_orm.isNotNull)(sessionCol("revokedAt")),
            (0, import_drizzle_orm.lte)(sessionCol("expiresAt"), now),
            (0, import_drizzle_orm.lte)(sessionCol("absoluteExpiresAt"), now)
          );
          const query = db.delete(tables.session).where(condition);
          if (dialect.supportsReturning && typeof query.returning === "function") {
            const rows = await query.returning();
            return rows.length;
          }
          const res = await query;
          return dialect.extractAffectedRows(res);
        } catch (err) {
          wrapDrizzleError(err, provider, "sessions.deleteExpired");
        }
      }
    },
    verificationTokens: {
      async create(input) {
        const now = /* @__PURE__ */ new Date();
        const safeId = (0, import_adapters2.assertStrictString)(input.id, "id");
        const payload = (0, import_adapters2.mapCanonicalToExternal)(
          {
            id: safeId,
            userId: (0, import_adapters2.assertStrictString)(input.userId, "userId"),
            identifier: (0, import_adapters2.assertStrictString)(input.identifier, "identifier"),
            purpose: (0, import_adapters2.assertStrictString)(input.purpose, "purpose"),
            tokenHash: (0, import_adapters2.assertStrictString)(input.tokenHash, "tokenHash"),
            expiresAt: input.expiresAt,
            createdAt: now,
            consumedAt: null
          },
          fields.verification
        );
        try {
          const query = db.insert(tables.verification).values(payload);
          if (dialect.supportsReturning && typeof query.returning === "function") {
            const rows2 = await query.returning();
            const first2 = rows2[0];
            if (!first2) {
              throw new import_sea_auth4.SeaAuthDatabaseError(
                "DATABASE_QUERY_FAILED",
                "Drizzle verification token INSERT returned no row."
              );
            }
            return (0, import_adapters2.mapExternalToVerification)(first2, fields.verification);
          }
          await query;
          const rows = await db.select().from(tables.verification).where((0, import_drizzle_orm.eq)(tokenCol("id"), safeId)).limit(1);
          const first = rows[0];
          if (!first) {
            throw new import_sea_auth4.SeaAuthDatabaseError(
              "DATABASE_QUERY_FAILED",
              "Inserted Drizzle verification token row could not be read."
            );
          }
          return (0, import_adapters2.mapExternalToVerification)(first, fields.verification);
        } catch (err) {
          wrapDrizzleError(err, provider, "verificationTokens.create");
        }
      },
      async findByTokenHash(tokenHash, purpose) {
        try {
          const rows = await db.select().from(tables.verification).where(
            (0, import_drizzle_orm.and)(
              (0, import_drizzle_orm.eq)(tokenCol("tokenHash"), (0, import_adapters2.assertStrictString)(tokenHash, "tokenHash")),
              (0, import_drizzle_orm.eq)(tokenCol("purpose"), (0, import_adapters2.assertStrictString)(purpose, "purpose"))
            )
          ).limit(1);
          return rows[0] ? (0, import_adapters2.mapExternalToVerification)(rows[0], fields.verification) : null;
        } catch (err) {
          wrapDrizzleError(err, provider, "verificationTokens.findByTokenHash");
        }
      },
      async consumeByTokenHash(tokenHash, purpose, now) {
        const safeHash = (0, import_adapters2.assertStrictString)(tokenHash, "tokenHash");
        const safePurpose = (0, import_adapters2.assertStrictString)(purpose, "purpose");
        const condition = (0, import_drizzle_orm.and)(
          (0, import_drizzle_orm.eq)(tokenCol("tokenHash"), safeHash),
          (0, import_drizzle_orm.eq)(tokenCol("purpose"), safePurpose),
          (0, import_drizzle_orm.isNull)(tokenCol("consumedAt")),
          (0, import_drizzle_orm.gt)(tokenCol("expiresAt"), now)
        );
        const patch = (0, import_adapters2.mapCanonicalToExternal)({ consumedAt: now }, fields.verification);
        try {
          const query = db.update(tables.verification).set(patch).where(condition);
          if (dialect.supportsReturning && typeof query.returning === "function") {
            const rows2 = await query.returning();
            return rows2[0] ? (0, import_adapters2.mapExternalToVerification)(rows2[0], fields.verification) : null;
          }
          const res = await query;
          if (dialect.extractAffectedRows(res) !== 1) return null;
          const rows = await db.select().from(tables.verification).where((0, import_drizzle_orm.and)((0, import_drizzle_orm.eq)(tokenCol("tokenHash"), safeHash), (0, import_drizzle_orm.eq)(tokenCol("purpose"), safePurpose))).limit(1);
          return rows[0] ? (0, import_adapters2.mapExternalToVerification)(rows[0], fields.verification) : null;
        } catch (err) {
          wrapDrizzleError(err, provider, "verificationTokens.consumeByTokenHash");
        }
      },
      async deleteByUserAndPurpose(userId, purpose) {
        try {
          const query = db.delete(tables.verification).where(
            (0, import_drizzle_orm.and)(
              (0, import_drizzle_orm.eq)(tokenCol("userId"), (0, import_adapters2.assertStrictString)(userId, "userId")),
              (0, import_drizzle_orm.eq)(tokenCol("purpose"), (0, import_adapters2.assertStrictString)(purpose, "purpose"))
            )
          );
          if (dialect.supportsReturning && typeof query.returning === "function") {
            const rows = await query.returning();
            return rows.length;
          }
          const res = await query;
          return dialect.extractAffectedRows(res);
        } catch (err) {
          wrapDrizzleError(err, provider, "verificationTokens.deleteByUserAndPurpose");
        }
      },
      async deleteExpired(now) {
        try {
          const query = db.delete(tables.verification).where((0, import_drizzle_orm.or)((0, import_drizzle_orm.isNotNull)(tokenCol("consumedAt")), (0, import_drizzle_orm.lte)(tokenCol("expiresAt"), now)));
          if (dialect.supportsReturning && typeof query.returning === "function") {
            const rows = await query.returning();
            return rows.length;
          }
          const res = await query;
          return dialect.extractAffectedRows(res);
        } catch (err) {
          wrapDrizzleError(err, provider, "verificationTokens.deleteExpired");
        }
      }
    },
    ...accountsRepo !== void 0 ? { accounts: accountsRepo } : {}
  };
}
function drizzleAdapter(db, options) {
  const mapping = resolveDrizzleMapping(options);
  const dialect = getDrizzleDialectCapabilities(options.provider);
  const repos = createRepositories(db, mapping, dialect);
  const execDb = asExecutable(db);
  const adapter = {
    name: `@sea-auth/drizzle:${options.provider}`,
    dialect: options.provider,
    provider: options.provider,
    supportsTransactions: typeof db.transaction === "function",
    tables: mapping.tables,
    ...repos,
    async disconnect() {
      if (options.onDisconnect) {
        await options.onDisconnect();
      }
    },
    async healthCheck() {
      const started = Date.now();
      try {
        if (typeof execDb.execute === "function") {
          await execDb.execute(import_drizzle_orm.sql`SELECT 1`);
        } else if (typeof execDb.run === "function") {
          await execDb.run(import_drizzle_orm.sql`SELECT 1`);
        } else {
          await execDb.select().from(mapping.tables.user).limit(1);
        }
        return { ok: true, latencyMs: Date.now() - started };
      } catch {
        return { ok: false, latencyMs: Date.now() - started };
      }
    },
    transaction(fn) {
      return executeDrizzleTransaction(
        db,
        options.provider,
        (txDb) => ({
          ...adapter,
          ...createRepositories(txDb, mapping, dialect)
        }),
        fn
      );
    }
  };
  return adapter;
}

// src/schema/index.ts
var import_adapters3 = require("@sea-auth/adapters");
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  drizzleAdapter,
  executeDrizzleTransaction,
  generateDrizzleSchema,
  getDrizzleColumn,
  getDrizzleDialectCapabilities,
  isDrizzleUniqueConstraintError,
  mergeDrizzleSchema,
  resolveDrizzleMapping,
  wrapDrizzleError
});
//# sourceMappingURL=index.cjs.map
