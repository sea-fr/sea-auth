// src/adapter.ts
import {
  assertStrictString,
  mapCanonicalToExternal,
  mapExternalToAccount,
  mapExternalToSession,
  mapExternalToUser,
  mapExternalToVerification
} from "@sea-auth/adapters";
import { and, asc, eq, gt, isNotNull, isNull, lte, ne, or, sql } from "drizzle-orm";
import {
  SeaAuthDatabaseError as SeaAuthDatabaseError3
} from "sea-auth";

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
import { SeaAuthDatabaseError, SeaAuthError } from "sea-auth";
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
  if (err instanceof SeaAuthError) {
    throw err;
  }
  if (isDrizzleUniqueConstraintError(err, provider)) {
    throw new SeaAuthDatabaseError(
      "DATABASE_CONFLICT",
      `drizzle(${provider}).${context}: unique constraint violation.`,
      { cause: err }
    );
  }
  throw new SeaAuthDatabaseError(
    "DATABASE_QUERY_FAILED",
    `drizzle(${provider}).${context} failed.`,
    { cause: err }
  );
}

// src/mapping/index.ts
import {
  resolveAllFieldMaps
} from "@sea-auth/adapters";
import { SeaAuthConfigError } from "sea-auth";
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
    throw new SeaAuthConfigError(
      "CONFIG_INVALID",
      `Drizzle table for "${modelName}" is missing required mapped column(s): ${missing.join(", ")}.`
    );
  }
}
function getDrizzleColumn(table, fieldName, modelName) {
  const col = table[fieldName];
  if (!col || typeof col !== "object") {
    throw new SeaAuthConfigError(
      "CONFIG_INVALID",
      `Drizzle column "${fieldName}" does not exist on mapped "${modelName}" table.`
    );
  }
  return col;
}
function resolveDrizzleMapping(options) {
  const fields = resolveAllFieldMaps(options.fields);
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
    throw new SeaAuthConfigError(
      "CONFIG_INVALID",
      'Drizzle adapter requires a mapped "user" table (pass `tables.user` or include `users`/`user` in `schema`).'
    );
  }
  if (!session) {
    throw new SeaAuthConfigError(
      "CONFIG_INVALID",
      'Drizzle adapter requires a mapped "session" table (pass `tables.session` or include `sessions`/`session` in `schema`).'
    );
  }
  if (!verification) {
    throw new SeaAuthConfigError(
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
import { SeaAuthDatabaseError as SeaAuthDatabaseError2, SeaAuthError as SeaAuthError2 } from "sea-auth";
async function executeDrizzleTransaction(db, provider, createTxAdapter, fn) {
  if (typeof db.transaction !== "function") {
    throw new SeaAuthDatabaseError2(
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
    if (err instanceof SeaAuthError2) {
      throw err;
    }
    const msg = err instanceof Error ? err.message : String(err);
    if (provider === "sqlite" && /cannot return a promise|async/i.test(msg)) {
      throw new SeaAuthDatabaseError2(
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
        const safeId = assertStrictString(input.id, "id");
        const payload = mapCanonicalToExternal(
          {
            id: safeId,
            userId: assertStrictString(input.userId, "userId"),
            providerId: assertStrictString(input.providerId, "providerId"),
            accountId: assertStrictString(input.accountId, "accountId"),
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
              throw new SeaAuthDatabaseError3(
                "DATABASE_QUERY_FAILED",
                "Drizzle account INSERT returned no row."
              );
            }
            return mapExternalToAccount(first2, fields.account);
          }
          await query;
          const rows = await db.select().from(accountTable).where(eq(acctCol("id"), safeId)).limit(1);
          const first = rows[0];
          if (!first) {
            throw new SeaAuthDatabaseError3(
              "DATABASE_QUERY_FAILED",
              "Inserted Drizzle account row could not be read."
            );
          }
          return mapExternalToAccount(first, fields.account);
        } catch (err) {
          wrapDrizzleError(err, provider, "accounts.create");
        }
      },
      async findById(id) {
        try {
          const rows = await db.select().from(accountTable).where(eq(acctCol("id"), assertStrictString(id, "id"))).limit(1);
          return rows[0] ? mapExternalToAccount(rows[0], fields.account) : null;
        } catch (err) {
          wrapDrizzleError(err, provider, "accounts.findById");
        }
      },
      async findByProviderAccount(providerId, accountId) {
        try {
          const rows = await db.select().from(accountTable).where(
            and(
              eq(acctCol("providerId"), assertStrictString(providerId, "providerId")),
              eq(acctCol("accountId"), assertStrictString(accountId, "accountId"))
            )
          ).limit(1);
          return rows[0] ? mapExternalToAccount(rows[0], fields.account) : null;
        } catch (err) {
          wrapDrizzleError(err, provider, "accounts.findByProviderAccount");
        }
      },
      async findByUserId(userId) {
        try {
          const rows = await db.select().from(accountTable).where(eq(acctCol("userId"), assertStrictString(userId, "userId"))).orderBy(asc(acctCol("createdAt")));
          return rows.map((row) => mapExternalToAccount(row, fields.account));
        } catch (err) {
          wrapDrizzleError(err, provider, "accounts.findByUserId");
        }
      },
      async update(id, data) {
        const safeId = assertStrictString(id, "id");
        const patch = mapCanonicalToExternal(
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
          const query = db.update(accountTable).set(patch).where(eq(acctCol("id"), safeId));
          if (dialect.supportsReturning && typeof query.returning === "function") {
            const rows2 = await query.returning();
            return rows2[0] ? mapExternalToAccount(rows2[0], fields.account) : null;
          }
          const res = await query;
          if (dialect.extractAffectedRows(res) === 0) return null;
          const rows = await db.select().from(accountTable).where(eq(acctCol("id"), safeId)).limit(1);
          return rows[0] ? mapExternalToAccount(rows[0], fields.account) : null;
        } catch (err) {
          wrapDrizzleError(err, provider, "accounts.update");
        }
      },
      async delete(id) {
        try {
          const query = db.delete(accountTable).where(eq(acctCol("id"), assertStrictString(id, "id")));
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
          const query = db.delete(accountTable).where(eq(acctCol("userId"), assertStrictString(userId, "userId")));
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
        const safeId = assertStrictString(input.id, "id");
        const payload = mapCanonicalToExternal(
          {
            id: safeId,
            email: assertStrictString(input.email, "email"),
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
              throw new SeaAuthDatabaseError3(
                "DATABASE_QUERY_FAILED",
                "Drizzle user INSERT returned no row."
              );
            }
            return mapExternalToUser(first2, fields.user);
          }
          await query;
          const rows = await db.select().from(tables.user).where(eq(userCol("id"), safeId)).limit(1);
          const first = rows[0];
          if (!first) {
            throw new SeaAuthDatabaseError3(
              "DATABASE_QUERY_FAILED",
              "Inserted Drizzle user row could not be read."
            );
          }
          return mapExternalToUser(first, fields.user);
        } catch (err) {
          wrapDrizzleError(err, provider, "users.create");
        }
      },
      async findById(id) {
        try {
          const rows = await db.select().from(tables.user).where(eq(userCol("id"), assertStrictString(id, "id"))).limit(1);
          return rows[0] ? mapExternalToUser(rows[0], fields.user) : null;
        } catch (err) {
          wrapDrizzleError(err, provider, "users.findById");
        }
      },
      async findByEmail(normalizedEmail) {
        try {
          const rows = await db.select().from(tables.user).where(eq(userCol("email"), assertStrictString(normalizedEmail, "email"))).limit(1);
          return rows[0] ? mapExternalToUser(rows[0], fields.user) : null;
        } catch (err) {
          wrapDrizzleError(err, provider, "users.findByEmail");
        }
      },
      async update(id, data) {
        const safeId = assertStrictString(id, "id");
        const patch = mapCanonicalToExternal(
          {
            email: data.email !== void 0 ? assertStrictString(data.email, "email") : void 0,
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
          const query = db.update(tables.user).set(patch).where(eq(userCol("id"), safeId));
          if (dialect.supportsReturning && typeof query.returning === "function") {
            const rows2 = await query.returning();
            return rows2[0] ? mapExternalToUser(rows2[0], fields.user) : null;
          }
          const res = await query;
          if (dialect.extractAffectedRows(res) === 0) return null;
          const rows = await db.select().from(tables.user).where(eq(userCol("id"), safeId)).limit(1);
          return rows[0] ? mapExternalToUser(rows[0], fields.user) : null;
        } catch (err) {
          wrapDrizzleError(err, provider, "users.update");
        }
      },
      async delete(id) {
        try {
          const query = db.delete(tables.user).where(eq(userCol("id"), assertStrictString(id, "id")));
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
        const safeId = assertStrictString(input.id, "id");
        const payload = mapCanonicalToExternal(
          {
            id: safeId,
            userId: assertStrictString(input.userId, "userId"),
            tokenHash: assertStrictString(input.tokenHash, "tokenHash"),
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
              throw new SeaAuthDatabaseError3(
                "DATABASE_QUERY_FAILED",
                "Drizzle session INSERT returned no row."
              );
            }
            return mapExternalToSession(first2, fields.session);
          }
          await query;
          const rows = await db.select().from(tables.session).where(eq(sessionCol("id"), safeId)).limit(1);
          const first = rows[0];
          if (!first) {
            throw new SeaAuthDatabaseError3(
              "DATABASE_QUERY_FAILED",
              "Inserted Drizzle session row could not be read."
            );
          }
          return mapExternalToSession(first, fields.session);
        } catch (err) {
          wrapDrizzleError(err, provider, "sessions.create");
        }
      },
      async findById(id) {
        try {
          const rows = await db.select().from(tables.session).where(eq(sessionCol("id"), assertStrictString(id, "id"))).limit(1);
          return rows[0] ? mapExternalToSession(rows[0], fields.session) : null;
        } catch (err) {
          wrapDrizzleError(err, provider, "sessions.findById");
        }
      },
      async findByTokenHash(tokenHash) {
        try {
          const rows = await db.select().from(tables.session).where(eq(sessionCol("tokenHash"), assertStrictString(tokenHash, "tokenHash"))).limit(1);
          return rows[0] ? mapExternalToSession(rows[0], fields.session) : null;
        } catch (err) {
          wrapDrizzleError(err, provider, "sessions.findByTokenHash");
        }
      },
      async findByUserId(userId) {
        try {
          const rows = await db.select().from(tables.session).where(
            and(
              eq(sessionCol("userId"), assertStrictString(userId, "userId")),
              isNull(sessionCol("revokedAt"))
            )
          ).orderBy(asc(sessionCol("createdAt")));
          return rows.map((row) => mapExternalToSession(row, fields.session));
        } catch (err) {
          wrapDrizzleError(err, provider, "sessions.findByUserId");
        }
      },
      async update(id, data) {
        const safeId = assertStrictString(id, "id");
        const patch = mapCanonicalToExternal(
          {
            tokenHash: data.tokenHash !== void 0 ? assertStrictString(data.tokenHash, "tokenHash") : void 0,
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
          const rows = await db.select().from(tables.session).where(eq(sessionCol("id"), safeId)).limit(1);
          return rows[0] ? mapExternalToSession(rows[0], fields.session) : null;
        }
        try {
          const query = db.update(tables.session).set(patch).where(eq(sessionCol("id"), safeId));
          if (dialect.supportsReturning && typeof query.returning === "function") {
            const rows2 = await query.returning();
            return rows2[0] ? mapExternalToSession(rows2[0], fields.session) : null;
          }
          const res = await query;
          if (dialect.extractAffectedRows(res) === 0) return null;
          const rows = await db.select().from(tables.session).where(eq(sessionCol("id"), safeId)).limit(1);
          return rows[0] ? mapExternalToSession(rows[0], fields.session) : null;
        } catch (err) {
          wrapDrizzleError(err, provider, "sessions.update");
        }
      },
      async delete(id) {
        try {
          const query = db.delete(tables.session).where(eq(sessionCol("id"), assertStrictString(id, "id")));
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
          const safeUserId = assertStrictString(userId, "userId");
          const condition = exceptSessionId !== void 0 ? and(
            eq(sessionCol("userId"), safeUserId),
            ne(sessionCol("id"), assertStrictString(exceptSessionId, "exceptSessionId"))
          ) : eq(sessionCol("userId"), safeUserId);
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
          const condition = or(
            isNotNull(sessionCol("revokedAt")),
            lte(sessionCol("expiresAt"), now),
            lte(sessionCol("absoluteExpiresAt"), now)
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
        const safeId = assertStrictString(input.id, "id");
        const payload = mapCanonicalToExternal(
          {
            id: safeId,
            userId: assertStrictString(input.userId, "userId"),
            identifier: assertStrictString(input.identifier, "identifier"),
            purpose: assertStrictString(input.purpose, "purpose"),
            tokenHash: assertStrictString(input.tokenHash, "tokenHash"),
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
              throw new SeaAuthDatabaseError3(
                "DATABASE_QUERY_FAILED",
                "Drizzle verification token INSERT returned no row."
              );
            }
            return mapExternalToVerification(first2, fields.verification);
          }
          await query;
          const rows = await db.select().from(tables.verification).where(eq(tokenCol("id"), safeId)).limit(1);
          const first = rows[0];
          if (!first) {
            throw new SeaAuthDatabaseError3(
              "DATABASE_QUERY_FAILED",
              "Inserted Drizzle verification token row could not be read."
            );
          }
          return mapExternalToVerification(first, fields.verification);
        } catch (err) {
          wrapDrizzleError(err, provider, "verificationTokens.create");
        }
      },
      async findByTokenHash(tokenHash, purpose) {
        try {
          const rows = await db.select().from(tables.verification).where(
            and(
              eq(tokenCol("tokenHash"), assertStrictString(tokenHash, "tokenHash")),
              eq(tokenCol("purpose"), assertStrictString(purpose, "purpose"))
            )
          ).limit(1);
          return rows[0] ? mapExternalToVerification(rows[0], fields.verification) : null;
        } catch (err) {
          wrapDrizzleError(err, provider, "verificationTokens.findByTokenHash");
        }
      },
      async consumeByTokenHash(tokenHash, purpose, now) {
        const safeHash = assertStrictString(tokenHash, "tokenHash");
        const safePurpose = assertStrictString(purpose, "purpose");
        const condition = and(
          eq(tokenCol("tokenHash"), safeHash),
          eq(tokenCol("purpose"), safePurpose),
          isNull(tokenCol("consumedAt")),
          gt(tokenCol("expiresAt"), now)
        );
        const patch = mapCanonicalToExternal({ consumedAt: now }, fields.verification);
        try {
          const query = db.update(tables.verification).set(patch).where(condition);
          if (dialect.supportsReturning && typeof query.returning === "function") {
            const rows2 = await query.returning();
            return rows2[0] ? mapExternalToVerification(rows2[0], fields.verification) : null;
          }
          const res = await query;
          if (dialect.extractAffectedRows(res) !== 1) return null;
          const rows = await db.select().from(tables.verification).where(and(eq(tokenCol("tokenHash"), safeHash), eq(tokenCol("purpose"), safePurpose))).limit(1);
          return rows[0] ? mapExternalToVerification(rows[0], fields.verification) : null;
        } catch (err) {
          wrapDrizzleError(err, provider, "verificationTokens.consumeByTokenHash");
        }
      },
      async deleteByUserAndPurpose(userId, purpose) {
        try {
          const query = db.delete(tables.verification).where(
            and(
              eq(tokenCol("userId"), assertStrictString(userId, "userId")),
              eq(tokenCol("purpose"), assertStrictString(purpose, "purpose"))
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
          const query = db.delete(tables.verification).where(or(isNotNull(tokenCol("consumedAt")), lte(tokenCol("expiresAt"), now)));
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
          await execDb.execute(sql`SELECT 1`);
        } else if (typeof execDb.run === "function") {
          await execDb.run(sql`SELECT 1`);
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
import {
  generateDrizzleSchema,
  mergeDrizzleSchema
} from "@sea-auth/adapters";
export {
  drizzleAdapter,
  executeDrizzleTransaction,
  generateDrizzleSchema,
  getDrizzleColumn,
  getDrizzleDialectCapabilities,
  isDrizzleUniqueConstraintError,
  mergeDrizzleSchema,
  resolveDrizzleMapping,
  wrapDrizzleError
};
//# sourceMappingURL=index.mjs.map
