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
  executePrismaTransaction: () => executePrismaTransaction,
  generatePrismaSchema: () => import_adapters3.generatePrismaSchema,
  getPrismaDelegate: () => getPrismaDelegate,
  getPrismaProviderCapabilities: () => getPrismaProviderCapabilities,
  isPrismaDelegate: () => isPrismaDelegate,
  isPrismaNotFoundError: () => isPrismaNotFoundError,
  isPrismaTransactionError: () => isPrismaTransactionError,
  isPrismaUniqueConstraintError: () => isPrismaUniqueConstraintError,
  mergePrismaSchema: () => import_adapters3.mergePrismaSchema,
  prismaAdapter: () => prismaAdapter,
  resolvePrismaMapping: () => resolvePrismaMapping,
  validatePrismaSchemaSyntax: () => import_adapters3.validatePrismaSchemaSyntax,
  wrapPrismaError: () => wrapPrismaError
});
module.exports = __toCommonJS(index_exports);

// src/adapter.ts
var import_adapters2 = require("@sea-auth/adapters");

// src/errors/index.ts
var import_sea_auth = require("sea-auth");
function getPrismaCode(err) {
  if (!err || typeof err !== "object") return void 0;
  const candidate = err;
  if (typeof candidate.code === "string") return candidate.code;
  if (candidate.cause && typeof candidate.cause === "object") {
    const nested = candidate.cause;
    if (typeof nested.code === "string") return nested.code;
  }
  return void 0;
}
function isPrismaUniqueConstraintError(err) {
  const code = getPrismaCode(err);
  if (code === "P2002") return true;
  if (err && typeof err === "object") {
    const msg = err.message ?? "";
    return /Unique constraint failed|E11000 duplicate key/i.test(msg);
  }
  return false;
}
function isPrismaNotFoundError(err) {
  return getPrismaCode(err) === "P2025";
}
function isPrismaTransactionError(err) {
  const code = getPrismaCode(err);
  if (code === "P2034" || code === "P2028") return true;
  if (err && typeof err === "object") {
    const msg = err.message ?? "";
    return /replica set|transaction.*closed|write conflict|deadlock/i.test(msg);
  }
  return false;
}
function wrapPrismaError(err, provider, context) {
  if (err instanceof import_sea_auth.SeaAuthError) {
    throw err;
  }
  if (isPrismaUniqueConstraintError(err)) {
    throw new import_sea_auth.SeaAuthDatabaseError(
      "DATABASE_CONFLICT",
      `prisma(${provider}).${context}: unique constraint violation (P2002).`,
      { cause: err }
    );
  }
  if (isPrismaTransactionError(err)) {
    const hint = provider === "mongodb" ? " Note: Prisma interactive transactions on MongoDB require a replica set deployment." : "";
    throw new import_sea_auth.SeaAuthDatabaseError(
      "DATABASE_TRANSACTION_FAILED",
      `prisma(${provider}).${context}: transaction failed.${hint}`,
      { cause: err }
    );
  }
  throw new import_sea_auth.SeaAuthDatabaseError(
    "DATABASE_QUERY_FAILED",
    `prisma(${provider}).${context} failed.`,
    { cause: err }
  );
}

// src/mapping/index.ts
var import_adapters = require("@sea-auth/adapters");
var import_sea_auth2 = require("sea-auth");
var REQUIRED_DELEGATE_METHODS = [
  "create",
  "findFirst",
  "findMany",
  "update",
  "updateMany",
  "delete",
  "deleteMany"
];
var SAFE_DELEGATE_NAME_REGEX = /^[a-zA-Z_][a-zA-Z0-9_]{0,62}$/;
function assertValidDelegateName(name, label) {
  const trimmed = name.trim();
  if (!SAFE_DELEGATE_NAME_REGEX.test(trimmed) || trimmed.startsWith("$")) {
    throw new import_sea_auth2.SeaAuthConfigError(
      "CONFIG_INVALID",
      `Invalid Prisma model delegate name for ${label}: "${name}".`
    );
  }
  return trimmed;
}
function isPrismaDelegate(value) {
  if (!value || typeof value !== "object") return false;
  const candidate = value;
  return REQUIRED_DELEGATE_METHODS.every((method) => typeof candidate[method] === "function");
}
function getPrismaDelegate(client, delegateName, modelRole) {
  const candidate = client[delegateName];
  if (!isPrismaDelegate(candidate)) {
    throw new import_sea_auth2.SeaAuthConfigError(
      "CONFIG_INVALID",
      `PrismaClient is missing a valid delegate "${delegateName}" for model "${modelRole}". Verify your schema.prisma model names and run \`npx prisma generate\`.`
    );
  }
  return candidate;
}
function resolvePrismaMapping(client, options) {
  const fields = (0, import_adapters.resolveAllFieldMaps)(options.fields);
  const userName = assertValidDelegateName(options.models?.user ?? "user", "models.user");
  const sessionName = assertValidDelegateName(
    options.models?.session ?? "session",
    "models.session"
  );
  const verificationName = assertValidDelegateName(
    options.models?.verification ?? "verification",
    "models.verification"
  );
  getPrismaDelegate(client, userName, "user");
  getPrismaDelegate(client, sessionName, "session");
  getPrismaDelegate(client, verificationName, "verification");
  let accountName;
  if (options.models?.account !== void 0) {
    accountName = assertValidDelegateName(options.models.account, "models.account");
    getPrismaDelegate(client, accountName, "account");
  } else if (isPrismaDelegate(client["account"])) {
    accountName = "account";
  }
  const custom = {};
  if (options.models) {
    for (const [key, delegate] of Object.entries(options.models)) {
      if (key !== "user" && key !== "session" && key !== "account" && key !== "verification" && delegate !== void 0) {
        const safeName = assertValidDelegateName(delegate, `models.${key}`);
        getPrismaDelegate(client, safeName, key);
        custom[key] = safeName;
      }
    }
  }
  return {
    fields,
    models: Object.freeze({
      user: userName,
      session: sessionName,
      verification: verificationName,
      ...accountName !== void 0 ? { account: accountName } : {},
      custom: Object.freeze(custom)
    })
  };
}

// src/provider/index.ts
function getPrismaProviderCapabilities(provider) {
  const nativeJson = provider !== "sqlite";
  return {
    provider,
    nativeJson,
    supportsPrismaMigrate: provider !== "mongodb",
    requiresReplicaSetForTransactions: provider === "mongodb",
    encodeJson(value) {
      if (value === null || value === void 0) return null;
      return nativeJson ? value : JSON.stringify(value);
    }
  };
}

// src/transaction/index.ts
var import_sea_auth3 = require("sea-auth");
async function executePrismaTransaction(prisma, provider, createTxAdapter, fn, txOptions) {
  if (typeof prisma.$transaction !== "function") {
    throw new import_sea_auth3.SeaAuthDatabaseError(
      "DATABASE_TRANSACTION_FAILED",
      `PrismaClient (${provider}) does not expose interactive $transaction(). Refusing non-transactional fallback.`
    );
  }
  let callbackError;
  let hasCallbackError = false;
  try {
    return await prisma.$transaction(
      async (txClient) => {
        const txAdapter = createTxAdapter(txClient);
        try {
          return await fn(txAdapter);
        } catch (err) {
          hasCallbackError = true;
          callbackError = err;
          throw err;
        }
      },
      txOptions
    );
  } catch (err) {
    if (hasCallbackError) {
      throw callbackError;
    }
    if (err instanceof import_sea_auth3.SeaAuthError) {
      throw err;
    }
    wrapPrismaError(err, provider, "transaction");
  }
}

// src/adapter.ts
function createPrismaRepositories(client, mapping, caps) {
  const { models, fields } = mapping;
  const provider = caps.provider;
  const userDelegate = getPrismaDelegate(client, models.user, "user");
  const sessionDelegate = getPrismaDelegate(client, models.session, "session");
  const verificationDelegate = getPrismaDelegate(client, models.verification, "verification");
  const accountDelegate = models.account ? getPrismaDelegate(client, models.account, "account") : void 0;
  const accountsRepo = accountDelegate ? {
    async create(input) {
      const now = /* @__PURE__ */ new Date();
      const data = (0, import_adapters2.mapCanonicalToExternal)(
        {
          id: (0, import_adapters2.assertStrictString)(input.id, "id"),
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
        const row = await accountDelegate.create({ data });
        return (0, import_adapters2.mapExternalToAccount)(row, fields.account);
      } catch (err) {
        wrapPrismaError(err, provider, "accounts.create");
      }
    },
    async findById(id) {
      try {
        const row = await accountDelegate.findFirst({
          where: { [fields.account.id]: (0, import_adapters2.assertStrictString)(id, "id") }
        });
        return row ? (0, import_adapters2.mapExternalToAccount)(row, fields.account) : null;
      } catch (err) {
        wrapPrismaError(err, provider, "accounts.findById");
      }
    },
    async findByProviderAccount(providerId, accountId) {
      try {
        const row = await accountDelegate.findFirst({
          where: {
            [fields.account.providerId]: (0, import_adapters2.assertStrictString)(providerId, "providerId"),
            [fields.account.accountId]: (0, import_adapters2.assertStrictString)(accountId, "accountId")
          }
        });
        return row ? (0, import_adapters2.mapExternalToAccount)(row, fields.account) : null;
      } catch (err) {
        wrapPrismaError(err, provider, "accounts.findByProviderAccount");
      }
    },
    async findByUserId(userId) {
      try {
        const rows = await accountDelegate.findMany({
          where: { [fields.account.userId]: (0, import_adapters2.assertStrictString)(userId, "userId") },
          orderBy: { [fields.account.createdAt]: "asc" }
        });
        return rows.map((row) => (0, import_adapters2.mapExternalToAccount)(row, fields.account));
      } catch (err) {
        wrapPrismaError(err, provider, "accounts.findByUserId");
      }
    },
    async update(id, input) {
      const safeId = (0, import_adapters2.assertStrictString)(id, "id");
      const data = (0, import_adapters2.mapCanonicalToExternal)(
        {
          accessToken: input.accessToken,
          refreshToken: input.refreshToken,
          idToken: input.idToken,
          accessTokenExpiresAt: input.accessTokenExpiresAt,
          refreshTokenExpiresAt: input.refreshTokenExpiresAt,
          scope: input.scope,
          password: input.password,
          updatedAt: /* @__PURE__ */ new Date()
        },
        fields.account
      );
      try {
        const row = await accountDelegate.update({
          where: { [fields.account.id]: safeId },
          data
        });
        return (0, import_adapters2.mapExternalToAccount)(row, fields.account);
      } catch (err) {
        if (isPrismaNotFoundError(err)) return null;
        wrapPrismaError(err, provider, "accounts.update");
      }
    },
    async delete(id) {
      try {
        await accountDelegate.delete({
          where: { [fields.account.id]: (0, import_adapters2.assertStrictString)(id, "id") }
        });
        return true;
      } catch (err) {
        if (isPrismaNotFoundError(err)) return false;
        wrapPrismaError(err, provider, "accounts.delete");
      }
    },
    async deleteByUserId(userId) {
      try {
        const res = await accountDelegate.deleteMany({
          where: { [fields.account.userId]: (0, import_adapters2.assertStrictString)(userId, "userId") }
        });
        return res.count;
      } catch (err) {
        wrapPrismaError(err, provider, "accounts.deleteByUserId");
      }
    }
  } : void 0;
  return {
    users: {
      async create(input) {
        const now = /* @__PURE__ */ new Date();
        const data = (0, import_adapters2.mapCanonicalToExternal)(
          {
            id: (0, import_adapters2.assertStrictString)(input.id, "id"),
            email: (0, import_adapters2.assertStrictString)(input.email, "email"),
            emailVerified: input.emailVerified,
            name: input.name,
            passwordHash: input.passwordHash,
            passwordUpdatedAt: input.passwordUpdatedAt,
            metadata: caps.encodeJson(input.metadata ?? null),
            createdAt: now,
            updatedAt: now
          },
          fields.user
        );
        try {
          const row = await userDelegate.create({ data });
          return (0, import_adapters2.mapExternalToUser)(row, fields.user);
        } catch (err) {
          wrapPrismaError(err, provider, "users.create");
        }
      },
      async findById(id) {
        try {
          const row = await userDelegate.findFirst({
            where: { [fields.user.id]: (0, import_adapters2.assertStrictString)(id, "id") }
          });
          return row ? (0, import_adapters2.mapExternalToUser)(row, fields.user) : null;
        } catch (err) {
          wrapPrismaError(err, provider, "users.findById");
        }
      },
      async findByEmail(normalizedEmail) {
        try {
          const row = await userDelegate.findFirst({
            where: { [fields.user.email]: (0, import_adapters2.assertStrictString)(normalizedEmail, "email") }
          });
          return row ? (0, import_adapters2.mapExternalToUser)(row, fields.user) : null;
        } catch (err) {
          wrapPrismaError(err, provider, "users.findByEmail");
        }
      },
      async update(id, input) {
        const safeId = (0, import_adapters2.assertStrictString)(id, "id");
        const data = (0, import_adapters2.mapCanonicalToExternal)(
          {
            email: input.email !== void 0 ? (0, import_adapters2.assertStrictString)(input.email, "email") : void 0,
            emailVerified: input.emailVerified,
            name: input.name,
            passwordHash: input.passwordHash,
            passwordUpdatedAt: input.passwordUpdatedAt,
            metadata: input.metadata !== void 0 ? caps.encodeJson(input.metadata) : void 0,
            updatedAt: /* @__PURE__ */ new Date()
          },
          fields.user
        );
        try {
          const row = await userDelegate.update({
            where: { [fields.user.id]: safeId },
            data
          });
          return (0, import_adapters2.mapExternalToUser)(row, fields.user);
        } catch (err) {
          if (isPrismaNotFoundError(err)) return null;
          wrapPrismaError(err, provider, "users.update");
        }
      },
      async delete(id) {
        try {
          await userDelegate.delete({
            where: { [fields.user.id]: (0, import_adapters2.assertStrictString)(id, "id") }
          });
          return true;
        } catch (err) {
          if (isPrismaNotFoundError(err)) return false;
          wrapPrismaError(err, provider, "users.delete");
        }
      }
    },
    sessions: {
      async create(input) {
        const now = /* @__PURE__ */ new Date();
        const data = (0, import_adapters2.mapCanonicalToExternal)(
          {
            id: (0, import_adapters2.assertStrictString)(input.id, "id"),
            userId: (0, import_adapters2.assertStrictString)(input.userId, "userId"),
            tokenHash: (0, import_adapters2.assertStrictString)(input.tokenHash, "tokenHash"),
            expiresAt: input.expiresAt,
            absoluteExpiresAt: input.absoluteExpiresAt,
            createdAt: now,
            lastActiveAt: now,
            ipAddress: input.ipAddress ?? null,
            userAgent: input.userAgent ?? null,
            device: caps.encodeJson(input.device ?? null),
            metadata: caps.encodeJson(input.metadata ?? null),
            revokedAt: null
          },
          fields.session
        );
        try {
          const row = await sessionDelegate.create({ data });
          return (0, import_adapters2.mapExternalToSession)(row, fields.session);
        } catch (err) {
          wrapPrismaError(err, provider, "sessions.create");
        }
      },
      async findById(id) {
        try {
          const row = await sessionDelegate.findFirst({
            where: { [fields.session.id]: (0, import_adapters2.assertStrictString)(id, "id") }
          });
          return row ? (0, import_adapters2.mapExternalToSession)(row, fields.session) : null;
        } catch (err) {
          wrapPrismaError(err, provider, "sessions.findById");
        }
      },
      async findByTokenHash(tokenHash) {
        try {
          const row = await sessionDelegate.findFirst({
            where: { [fields.session.tokenHash]: (0, import_adapters2.assertStrictString)(tokenHash, "tokenHash") }
          });
          return row ? (0, import_adapters2.mapExternalToSession)(row, fields.session) : null;
        } catch (err) {
          wrapPrismaError(err, provider, "sessions.findByTokenHash");
        }
      },
      async findByUserId(userId) {
        try {
          const rows = await sessionDelegate.findMany({
            where: {
              [fields.session.userId]: (0, import_adapters2.assertStrictString)(userId, "userId"),
              [fields.session.revokedAt]: null
            },
            orderBy: { [fields.session.createdAt]: "asc" }
          });
          return rows.map((row) => (0, import_adapters2.mapExternalToSession)(row, fields.session));
        } catch (err) {
          wrapPrismaError(err, provider, "sessions.findByUserId");
        }
      },
      async update(id, input) {
        const safeId = (0, import_adapters2.assertStrictString)(id, "id");
        const data = (0, import_adapters2.mapCanonicalToExternal)(
          {
            tokenHash: input.tokenHash !== void 0 ? (0, import_adapters2.assertStrictString)(input.tokenHash, "tokenHash") : void 0,
            expiresAt: input.expiresAt,
            lastActiveAt: input.lastActiveAt,
            ipAddress: input.ipAddress,
            userAgent: input.userAgent,
            device: input.device !== void 0 ? caps.encodeJson(input.device) : void 0,
            revokedAt: input.revokedAt
          },
          fields.session
        );
        if (Object.keys(data).length === 0) {
          try {
            const row = await sessionDelegate.findFirst({
              where: { [fields.session.id]: safeId }
            });
            return row ? (0, import_adapters2.mapExternalToSession)(row, fields.session) : null;
          } catch (err) {
            wrapPrismaError(err, provider, "sessions.update");
          }
        }
        try {
          const row = await sessionDelegate.update({
            where: { [fields.session.id]: safeId },
            data
          });
          return (0, import_adapters2.mapExternalToSession)(row, fields.session);
        } catch (err) {
          if (isPrismaNotFoundError(err)) return null;
          wrapPrismaError(err, provider, "sessions.update");
        }
      },
      async delete(id) {
        try {
          await sessionDelegate.delete({
            where: { [fields.session.id]: (0, import_adapters2.assertStrictString)(id, "id") }
          });
          return true;
        } catch (err) {
          if (isPrismaNotFoundError(err)) return false;
          wrapPrismaError(err, provider, "sessions.delete");
        }
      },
      async deleteByUserId(userId, exceptSessionId) {
        try {
          const safeUserId = (0, import_adapters2.assertStrictString)(userId, "userId");
          const where = exceptSessionId !== void 0 ? {
            [fields.session.userId]: safeUserId,
            [fields.session.id]: {
              not: (0, import_adapters2.assertStrictString)(exceptSessionId, "exceptSessionId")
            }
          } : { [fields.session.userId]: safeUserId };
          const res = await sessionDelegate.deleteMany({ where });
          return res.count;
        } catch (err) {
          wrapPrismaError(err, provider, "sessions.deleteByUserId");
        }
      },
      async deleteExpired(now) {
        try {
          const res = await sessionDelegate.deleteMany({
            where: {
              OR: [
                { [fields.session.revokedAt]: { not: null } },
                { [fields.session.expiresAt]: { lte: now } },
                { [fields.session.absoluteExpiresAt]: { lte: now } }
              ]
            }
          });
          return res.count;
        } catch (err) {
          wrapPrismaError(err, provider, "sessions.deleteExpired");
        }
      }
    },
    verificationTokens: {
      async create(input) {
        const now = /* @__PURE__ */ new Date();
        const data = (0, import_adapters2.mapCanonicalToExternal)(
          {
            id: (0, import_adapters2.assertStrictString)(input.id, "id"),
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
          const row = await verificationDelegate.create({ data });
          return (0, import_adapters2.mapExternalToVerification)(row, fields.verification);
        } catch (err) {
          wrapPrismaError(err, provider, "verificationTokens.create");
        }
      },
      async findByTokenHash(tokenHash, purpose) {
        try {
          const row = await verificationDelegate.findFirst({
            where: {
              [fields.verification.tokenHash]: (0, import_adapters2.assertStrictString)(tokenHash, "tokenHash"),
              [fields.verification.purpose]: (0, import_adapters2.assertStrictString)(purpose, "purpose")
            }
          });
          return row ? (0, import_adapters2.mapExternalToVerification)(row, fields.verification) : null;
        } catch (err) {
          wrapPrismaError(err, provider, "verificationTokens.findByTokenHash");
        }
      },
      async consumeByTokenHash(tokenHash, purpose, now) {
        const safeHash = (0, import_adapters2.assertStrictString)(tokenHash, "tokenHash");
        const safePurpose = (0, import_adapters2.assertStrictString)(purpose, "purpose");
        try {
          const updated = await verificationDelegate.updateMany({
            where: {
              [fields.verification.tokenHash]: safeHash,
              [fields.verification.purpose]: safePurpose,
              [fields.verification.consumedAt]: null,
              [fields.verification.expiresAt]: { gt: now }
            },
            data: {
              [fields.verification.consumedAt]: now
            }
          });
          if (updated.count !== 1) return null;
          const row = await verificationDelegate.findFirst({
            where: {
              [fields.verification.tokenHash]: safeHash,
              [fields.verification.purpose]: safePurpose
            }
          });
          return row ? (0, import_adapters2.mapExternalToVerification)(row, fields.verification) : null;
        } catch (err) {
          wrapPrismaError(err, provider, "verificationTokens.consumeByTokenHash");
        }
      },
      async deleteByUserAndPurpose(userId, purpose) {
        try {
          const res = await verificationDelegate.deleteMany({
            where: {
              [fields.verification.userId]: (0, import_adapters2.assertStrictString)(userId, "userId"),
              [fields.verification.purpose]: (0, import_adapters2.assertStrictString)(purpose, "purpose")
            }
          });
          return res.count;
        } catch (err) {
          wrapPrismaError(err, provider, "verificationTokens.deleteByUserAndPurpose");
        }
      },
      async deleteExpired(now) {
        try {
          const res = await verificationDelegate.deleteMany({
            where: {
              OR: [
                { [fields.verification.consumedAt]: { not: null } },
                { [fields.verification.expiresAt]: { lte: now } }
              ]
            }
          });
          return res.count;
        } catch (err) {
          wrapPrismaError(err, provider, "verificationTokens.deleteExpired");
        }
      }
    },
    ...accountsRepo !== void 0 ? { accounts: accountsRepo } : {}
  };
}
function prismaAdapter(prisma, options) {
  const mapping = resolvePrismaMapping(prisma, options);
  const caps = getPrismaProviderCapabilities(options.provider);
  const repos = createPrismaRepositories(prisma, mapping, caps);
  const manageLifecycle = options.manageLifecycle === true;
  const adapter = {
    name: `@sea-auth/prisma:${options.provider}`,
    dialect: options.provider,
    provider: options.provider,
    supportsTransactions: typeof prisma.$transaction === "function",
    models: mapping.models,
    ...repos,
    async connect() {
      if (manageLifecycle && typeof prisma.$connect === "function") {
        await prisma.$connect();
      }
    },
    async disconnect() {
      if (manageLifecycle && typeof prisma.$disconnect === "function") {
        await prisma.$disconnect();
      }
    },
    async healthCheck() {
      const started = Date.now();
      try {
        if (options.provider === "mongodb" && typeof prisma.$runCommandRaw === "function") {
          await prisma.$runCommandRaw({ ping: 1 });
        } else if (options.provider !== "mongodb" && typeof prisma.$queryRawUnsafe === "function") {
          await prisma.$queryRawUnsafe("SELECT 1");
        } else {
          const userDelegate = getPrismaDelegate(prisma, mapping.models.user, "user");
          await userDelegate.findFirst({ where: {} });
        }
        return { ok: true, latencyMs: Date.now() - started };
      } catch {
        return { ok: false, latencyMs: Date.now() - started };
      }
    },
    transaction(fn) {
      return executePrismaTransaction(
        prisma,
        options.provider,
        (txClient) => ({
          ...adapter,
          ...createPrismaRepositories(txClient, mapping, caps)
        }),
        fn,
        options.transactionOptions
      );
    }
  };
  return adapter;
}

// src/index.ts
var import_adapters3 = require("@sea-auth/adapters");
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  executePrismaTransaction,
  generatePrismaSchema,
  getPrismaDelegate,
  getPrismaProviderCapabilities,
  isPrismaDelegate,
  isPrismaNotFoundError,
  isPrismaTransactionError,
  isPrismaUniqueConstraintError,
  mergePrismaSchema,
  prismaAdapter,
  resolvePrismaMapping,
  validatePrismaSchemaSyntax,
  wrapPrismaError
});
//# sourceMappingURL=index.cjs.map
