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
  createMongoAdapter: () => createMongoAdapter
});
module.exports = __toCommonJS(index_exports);
var import_adapters = require("@sea-auth/adapters");
var import_sea_auth = require("sea-auth");
function unwrapFindOneAndUpdate(raw) {
  if (!raw) return null;
  if (typeof raw === "object" && "value" in raw && !("_id" in raw)) {
    return raw.value ?? null;
  }
  return raw;
}
function isMongoDuplicateKeyError(err) {
  if (!err || typeof err !== "object") return false;
  return err.code === 11e3;
}
function wrapMongoError(err, context) {
  if (err instanceof import_sea_auth.SeaAuthError) throw err;
  if (isMongoDuplicateKeyError(err)) {
    throw new import_sea_auth.SeaAuthDatabaseError("DATABASE_CONFLICT", `${context}: duplicate key violation.`, {
      cause: err
    });
  }
  throw new import_sea_auth.SeaAuthDatabaseError("DATABASE_QUERY_FAILED", `${context} failed.`, {
    cause: err
  });
}
function docToUser(doc) {
  return {
    id: String(doc._id),
    email: String(doc.email),
    emailVerified: Boolean(doc.emailVerified),
    name: doc.name ?? null,
    passwordHash: doc.passwordHash ?? null,
    passwordUpdatedAt: (0, import_adapters.toNullableDate)(doc.passwordUpdatedAt),
    createdAt: (0, import_adapters.toDate)(doc.createdAt),
    updatedAt: (0, import_adapters.toDate)(doc.updatedAt),
    ...doc.metadata !== void 0 ? { metadata: { ...doc.metadata } } : {}
  };
}
function docToSession(doc) {
  return {
    id: String(doc._id),
    userId: String(doc.userId),
    tokenHash: String(doc.tokenHash),
    expiresAt: (0, import_adapters.toDate)(doc.expiresAt),
    absoluteExpiresAt: (0, import_adapters.toDate)(doc.absoluteExpiresAt),
    createdAt: (0, import_adapters.toDate)(doc.createdAt),
    lastActiveAt: (0, import_adapters.toDate)(doc.lastActiveAt),
    ipAddress: doc.ipAddress ?? null,
    userAgent: doc.userAgent ?? null,
    device: doc.device ? { ...doc.device } : null,
    revokedAt: (0, import_adapters.toNullableDate)(doc.revokedAt),
    ...doc.metadata !== void 0 ? { metadata: { ...doc.metadata } } : {}
  };
}
function docToToken(doc) {
  return {
    id: String(doc._id),
    userId: String(doc.userId),
    identifier: String(doc.identifier),
    purpose: doc.purpose,
    tokenHash: String(doc.tokenHash),
    expiresAt: (0, import_adapters.toDate)(doc.expiresAt),
    createdAt: (0, import_adapters.toDate)(doc.createdAt),
    consumedAt: (0, import_adapters.toNullableDate)(doc.consumedAt)
  };
}
function createRepositories(db, names, sessionOpt) {
  const usersCol = db.collection(names.users);
  const sessionsCol = db.collection(names.sessions);
  const tokensCol = db.collection(names.verificationTokens);
  return {
    users: {
      async create(input) {
        const now = /* @__PURE__ */ new Date();
        const doc = {
          _id: (0, import_adapters.assertStrictString)(input.id, "id"),
          email: (0, import_adapters.assertStrictString)(input.email, "email"),
          emailVerified: input.emailVerified,
          name: input.name,
          passwordHash: input.passwordHash,
          passwordUpdatedAt: input.passwordUpdatedAt,
          createdAt: now,
          updatedAt: now,
          ...input.metadata !== void 0 ? { metadata: { ...input.metadata } } : {}
        };
        try {
          await usersCol.insertOne(doc, sessionOpt);
          return docToUser(doc);
        } catch (err) {
          wrapMongoError(err, "mongodb.users.create");
        }
      },
      async findById(id) {
        try {
          const doc = await usersCol.findOne(
            { _id: (0, import_adapters.assertStrictString)(id, "id") },
            sessionOpt
          );
          return doc ? docToUser(doc) : null;
        } catch (err) {
          wrapMongoError(err, "mongodb.users.findById");
        }
      },
      async findByEmail(normalizedEmail) {
        try {
          const doc = await usersCol.findOne(
            { email: (0, import_adapters.assertStrictString)(normalizedEmail, "email") },
            sessionOpt
          );
          return doc ? docToUser(doc) : null;
        } catch (err) {
          wrapMongoError(err, "mongodb.users.findByEmail");
        }
      },
      async update(id, data) {
        const setFields = { updatedAt: /* @__PURE__ */ new Date() };
        if (data.email !== void 0) setFields["email"] = (0, import_adapters.assertStrictString)(data.email, "email");
        if (data.emailVerified !== void 0) setFields["emailVerified"] = data.emailVerified;
        if (data.name !== void 0) setFields["name"] = data.name;
        if (data.passwordHash !== void 0) setFields["passwordHash"] = data.passwordHash;
        if (data.passwordUpdatedAt !== void 0) setFields["passwordUpdatedAt"] = data.passwordUpdatedAt;
        if (data.metadata !== void 0) setFields["metadata"] = { ...data.metadata };
        try {
          const raw = await usersCol.findOneAndUpdate(
            { _id: (0, import_adapters.assertStrictString)(id, "id") },
            { $set: setFields },
            { returnDocument: "after", ...sessionOpt }
          );
          const doc = unwrapFindOneAndUpdate(raw);
          return doc ? docToUser(doc) : null;
        } catch (err) {
          wrapMongoError(err, "mongodb.users.update");
        }
      },
      async delete(id) {
        try {
          const res = await usersCol.deleteOne(
            { _id: (0, import_adapters.assertStrictString)(id, "id") },
            sessionOpt
          );
          return res.deletedCount > 0;
        } catch (err) {
          wrapMongoError(err, "mongodb.users.delete");
        }
      }
    },
    sessions: {
      async create(input) {
        const now = /* @__PURE__ */ new Date();
        const doc = {
          _id: (0, import_adapters.assertStrictString)(input.id, "id"),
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
        try {
          await sessionsCol.insertOne(doc, sessionOpt);
          return docToSession(doc);
        } catch (err) {
          wrapMongoError(err, "mongodb.sessions.create");
        }
      },
      async findById(id) {
        try {
          const doc = await sessionsCol.findOne(
            { _id: (0, import_adapters.assertStrictString)(id, "id") },
            sessionOpt
          );
          return doc ? docToSession(doc) : null;
        } catch (err) {
          wrapMongoError(err, "mongodb.sessions.findById");
        }
      },
      async findByTokenHash(tokenHash) {
        try {
          const doc = await sessionsCol.findOne(
            { tokenHash: (0, import_adapters.assertStrictString)(tokenHash, "tokenHash") },
            sessionOpt
          );
          return doc ? docToSession(doc) : null;
        } catch (err) {
          wrapMongoError(err, "mongodb.sessions.findByTokenHash");
        }
      },
      async findByUserId(userId) {
        try {
          const cursor = sessionsCol.find(
            { userId: (0, import_adapters.assertStrictString)(userId, "userId"), revokedAt: null },
            sessionOpt
          );
          const sorted = cursor.sort ? cursor.sort({ createdAt: 1 }) : cursor;
          const docs = await sorted.toArray();
          return docs.map(docToSession);
        } catch (err) {
          wrapMongoError(err, "mongodb.sessions.findByUserId");
        }
      },
      async update(id, data) {
        const setFields = {};
        if (data.tokenHash !== void 0) setFields["tokenHash"] = (0, import_adapters.assertStrictString)(data.tokenHash, "tokenHash");
        if (data.expiresAt !== void 0) setFields["expiresAt"] = data.expiresAt;
        if (data.lastActiveAt !== void 0) setFields["lastActiveAt"] = data.lastActiveAt;
        if (data.ipAddress !== void 0) setFields["ipAddress"] = data.ipAddress;
        if (data.userAgent !== void 0) setFields["userAgent"] = data.userAgent;
        if (data.device !== void 0) setFields["device"] = data.device ? { ...data.device } : null;
        if (data.revokedAt !== void 0) setFields["revokedAt"] = data.revokedAt;
        if (Object.keys(setFields).length === 0) {
          const existing = await sessionsCol.findOne(
            { _id: (0, import_adapters.assertStrictString)(id, "id") },
            sessionOpt
          );
          return existing ? docToSession(existing) : null;
        }
        try {
          const raw = await sessionsCol.findOneAndUpdate(
            { _id: (0, import_adapters.assertStrictString)(id, "id") },
            { $set: setFields },
            { returnDocument: "after", ...sessionOpt }
          );
          const doc = unwrapFindOneAndUpdate(raw);
          return doc ? docToSession(doc) : null;
        } catch (err) {
          wrapMongoError(err, "mongodb.sessions.update");
        }
      },
      async delete(id) {
        try {
          const res = await sessionsCol.deleteOne(
            { _id: (0, import_adapters.assertStrictString)(id, "id") },
            sessionOpt
          );
          return res.deletedCount > 0;
        } catch (err) {
          wrapMongoError(err, "mongodb.sessions.delete");
        }
      },
      async deleteByUserId(userId, exceptSessionId) {
        const filter = {
          userId: (0, import_adapters.assertStrictString)(userId, "userId")
        };
        if (exceptSessionId !== void 0) {
          filter["_id"] = { $ne: (0, import_adapters.assertStrictString)(exceptSessionId, "exceptSessionId") };
        }
        try {
          const res = await sessionsCol.deleteMany(filter, sessionOpt);
          return res.deletedCount;
        } catch (err) {
          wrapMongoError(err, "mongodb.sessions.deleteByUserId");
        }
      },
      async deleteExpired(now) {
        try {
          const res = await sessionsCol.deleteMany(
            {
              $or: [
                { revokedAt: { $ne: null } },
                { expiresAt: { $lte: now } },
                { absoluteExpiresAt: { $lte: now } }
              ]
            },
            sessionOpt
          );
          return res.deletedCount;
        } catch (err) {
          wrapMongoError(err, "mongodb.sessions.deleteExpired");
        }
      }
    },
    verificationTokens: {
      async create(input) {
        const doc = {
          _id: (0, import_adapters.assertStrictString)(input.id, "id"),
          userId: (0, import_adapters.assertStrictString)(input.userId, "userId"),
          identifier: (0, import_adapters.assertStrictString)(input.identifier, "identifier"),
          purpose: (0, import_adapters.assertStrictString)(input.purpose, "purpose"),
          tokenHash: (0, import_adapters.assertStrictString)(input.tokenHash, "tokenHash"),
          expiresAt: new Date(input.expiresAt.getTime()),
          createdAt: /* @__PURE__ */ new Date(),
          consumedAt: null
        };
        try {
          await tokensCol.insertOne(doc, sessionOpt);
          return docToToken(doc);
        } catch (err) {
          wrapMongoError(err, "mongodb.verificationTokens.create");
        }
      },
      async findByTokenHash(tokenHash, purpose) {
        try {
          const doc = await tokensCol.findOne(
            {
              tokenHash: (0, import_adapters.assertStrictString)(tokenHash, "tokenHash"),
              purpose: (0, import_adapters.assertStrictString)(purpose, "purpose")
            },
            sessionOpt
          );
          return doc ? docToToken(doc) : null;
        } catch (err) {
          wrapMongoError(err, "mongodb.verificationTokens.findByTokenHash");
        }
      },
      async consumeByTokenHash(tokenHash, purpose, now) {
        try {
          const raw = await tokensCol.findOneAndUpdate(
            {
              tokenHash: (0, import_adapters.assertStrictString)(tokenHash, "tokenHash"),
              purpose: (0, import_adapters.assertStrictString)(purpose, "purpose"),
              consumedAt: null,
              expiresAt: { $gt: now }
            },
            { $set: { consumedAt: now } },
            { returnDocument: "after", ...sessionOpt }
          );
          const doc = unwrapFindOneAndUpdate(raw);
          return doc ? docToToken(doc) : null;
        } catch (err) {
          wrapMongoError(err, "mongodb.verificationTokens.consumeByTokenHash");
        }
      },
      async deleteByUserAndPurpose(userId, purpose) {
        try {
          const res = await tokensCol.deleteMany(
            {
              userId: (0, import_adapters.assertStrictString)(userId, "userId"),
              purpose: (0, import_adapters.assertStrictString)(purpose, "purpose")
            },
            sessionOpt
          );
          return res.deletedCount;
        } catch (err) {
          wrapMongoError(err, "mongodb.verificationTokens.deleteByUserAndPurpose");
        }
      },
      async deleteExpired(now) {
        try {
          const res = await tokensCol.deleteMany(
            {
              $or: [{ consumedAt: { $ne: null } }, { expiresAt: { $lte: now } }]
            },
            sessionOpt
          );
          return res.deletedCount;
        } catch (err) {
          wrapMongoError(err, "mongodb.verificationTokens.deleteExpired");
        }
      }
    }
  };
}
function createMongoAdapter(db, options = {}) {
  const names = (0, import_adapters.resolveTableNames)(options);
  const repos = createRepositories(db, names);
  const ensureIndexesOnConnect = options.ensureIndexesOnConnect ?? true;
  async function ensureIndexes() {
    const usersCol = db.collection(names.users);
    const sessionsCol = db.collection(names.sessions);
    const tokensCol = db.collection(names.verificationTokens);
    await Promise.all([
      usersCol.createIndex?.({ email: 1 }, { unique: true, name: "uniq_sea_auth_email" }),
      sessionsCol.createIndex?.({ tokenHash: 1 }, { unique: true, name: "uniq_sea_auth_session_hash" }),
      sessionsCol.createIndex?.({ userId: 1 }, { name: "idx_sea_auth_session_user" }),
      sessionsCol.createIndex?.(
        { expiresAt: 1 },
        { expireAfterSeconds: 0, name: "ttl_sea_auth_session_expires" }
      ),
      tokensCol.createIndex?.({ tokenHash: 1 }, { unique: true, name: "uniq_sea_auth_vtoken_hash" }),
      tokensCol.createIndex?.({ userId: 1, purpose: 1 }, { name: "idx_sea_auth_vtoken_user" }),
      tokensCol.createIndex?.(
        { expiresAt: 1 },
        { expireAfterSeconds: 0, name: "ttl_sea_auth_vtoken_expires" }
      )
    ]);
  }
  const adapter = {
    name: "@sea-auth/mongodb",
    dialect: "mongodb",
    supportsTransactions: Boolean(options.startSession),
    ensureIndexes,
    ...repos,
    async connect() {
      if (ensureIndexesOnConnect) {
        await ensureIndexes();
      }
    },
    async healthCheck() {
      const started = Date.now();
      try {
        if (db.command) {
          await db.command({ ping: 1 });
        }
        return { ok: true, latencyMs: Date.now() - started };
      } catch {
        return { ok: false, latencyMs: Date.now() - started };
      }
    },
    ...options.startSession ? {
      async transaction(fn) {
        const clientSession = options.startSession();
        const txRepos = createRepositories(db, names, { session: clientSession });
        const txAdapter = { ...adapter, ...txRepos };
        try {
          return await clientSession.withTransaction(() => fn(txAdapter));
        } finally {
          await clientSession.endSession();
        }
      }
    } : {}
  };
  return adapter;
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  createMongoAdapter
});
//# sourceMappingURL=index.cjs.map
