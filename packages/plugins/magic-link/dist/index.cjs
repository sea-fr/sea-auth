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
  createMemoryMagicLinkStore: () => createMemoryMagicLinkStore,
  magicLinkPlugin: () => magicLinkPlugin
});
module.exports = __toCommonJS(index_exports);
var import_sea_auth = require("sea-auth");
function createMemoryMagicLinkStore() {
  const byHash = /* @__PURE__ */ new Map();
  return {
    create(record) {
      byHash.set(record.tokenHash, record);
    },
    consumeByTokenHash(tokenHash, now) {
      const existing = byHash.get(tokenHash);
      if (!existing || existing.consumedAt !== null || existing.expiresAt.getTime() <= now.getTime()) {
        return null;
      }
      const consumed = { ...existing, consumedAt: now };
      byHash.set(tokenHash, consumed);
      return consumed;
    },
    findByTokenHash(tokenHash) {
      return byHash.get(tokenHash) ?? null;
    },
    deleteByEmail(email) {
      for (const [hash, rec] of byHash.entries()) {
        if (rec.email === email && rec.consumedAt === null) {
          byHash.delete(hash);
        }
      }
    }
  };
}
function magicLinkPlugin(options) {
  const store = options.store ?? createMemoryMagicLinkStore();
  const rateLimitStore = options.rateLimitStore ?? new import_sea_auth.MemoryRateLimitStore();
  const expiresInSeconds = options.expiresInSeconds ?? 900;
  const autoCreateUser = options.autoCreateUser !== false;
  const maxRequests = options.maxRequestsPerWindow ?? 5;
  const rateLimitWindowSeconds = options.rateLimitWindowSeconds ?? 900;
  let runtimeCtx;
  let sessionManager;
  let extensionRef;
  function requireRuntime() {
    if (!runtimeCtx || !sessionManager) {
      throw new import_sea_auth.SeaAuthConfigError("ENGINE_NOT_INITIALIZED", "Magic Link plugin is not initialized.");
    }
    const db = runtimeCtx.config.database;
    if (!(0, import_sea_auth.isCoreDatabaseAdapter)(db)) {
      throw new import_sea_auth.SeaAuthError(
        "DATABASE_NOT_CONFIGURED",
        "Magic Link plugin requires a configured CoreDatabaseAdapter."
      );
    }
    return { ctx: runtimeCtx, db, sessions: sessionManager };
  }
  function createExtension(ctx) {
    runtimeCtx = ctx;
    sessionManager = new import_sea_auth.SessionManager({
      config: ctx.config,
      getAdapter: () => {
        const db = ctx.config.database;
        if (!(0, import_sea_auth.isCoreDatabaseAdapter)(db)) {
          throw new import_sea_auth.SeaAuthError("DATABASE_NOT_CONFIGURED", "Magic Link plugin requires a CoreDatabaseAdapter.");
        }
        return db;
      },
      events: ctx.events
    });
    const ext = {
      async request(input) {
        const { db } = requireRuntime();
        const email = (0, import_sea_auth.normalizeAndValidateEmail)(input.email);
        const rateKey = `magic-link:${email}:${input.ipAddress ?? "unknown"}`;
        const hit = await rateLimitStore.increment(rateKey, rateLimitWindowSeconds, maxRequests);
        if (!hit.allowed) {
          throw new import_sea_auth.SeaAuthSecurityError("SECURITY_RATE_LIMITED");
        }
        const safeRedirectTo = input.redirectTo !== void 0 ? (0, import_sea_auth.validateRedirectUrl)(input.redirectTo, ctx.config.trustedOrigins) : void 0;
        const existingUser = await db.users.findByEmail(email);
        if (!existingUser && !autoCreateUser) {
          return { accepted: true };
        }
        await store.deleteByEmail(email);
        const rawToken = (0, import_sea_auth.generateSecureToken)(32);
        const tokenHash = (0, import_sea_auth.hashTokenVerifier)(rawToken);
        const expiresAt = new Date(Date.now() + expiresInSeconds * 1e3);
        await store.create({
          id: (0, import_sea_auth.generateId)("mlk"),
          email,
          name: input.name !== void 0 ? (0, import_sea_auth.normalizeName)(input.name) : null,
          tokenHash,
          ...safeRedirectTo !== void 0 ? { redirectTo: safeRedirectTo } : {},
          expiresAt,
          consumedAt: null
        });
        const baseOrigin = ctx.config.trustedOrigins[0] ?? "http://localhost:3000";
        const baseVerify = options.verifyUrl ?? `${baseOrigin}${ctx.config.basePath}/magic-link/verify`;
        const verifyUrl = new URL(baseVerify);
        verifyUrl.searchParams.set("token", rawToken);
        await options.sendMagicLink({
          email,
          token: rawToken,
          url: verifyUrl.toString(),
          expiresAt,
          ...safeRedirectTo !== void 0 ? { redirectTo: safeRedirectTo } : {}
        });
        return { accepted: true };
      },
      async verify(input) {
        const { db, sessions } = requireRuntime();
        if (typeof input.token !== "string" || input.token.trim().length < 16) {
          throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID");
        }
        const tokenHash = (0, import_sea_auth.hashTokenVerifier)(input.token.trim());
        const now = /* @__PURE__ */ new Date();
        const consumed = await store.consumeByTokenHash(tokenHash, now);
        if (!consumed) {
          const existing = await store.findByTokenHash(tokenHash);
          if (existing?.consumedAt) {
            throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_TOKEN_REPLAYED");
          }
          if (existing && existing.expiresAt.getTime() <= now.getTime()) {
            throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_TOKEN_EXPIRED");
          }
          throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID");
        }
        let userRecord = await db.users.findByEmail(consumed.email);
        let isNewUser = false;
        if (!userRecord) {
          if (!autoCreateUser) {
            throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_USER_NOT_FOUND");
          }
          userRecord = await db.users.create({
            id: (0, import_sea_auth.generateId)("usr"),
            email: consumed.email,
            emailVerified: true,
            name: consumed.name ?? null,
            passwordHash: null,
            passwordUpdatedAt: null
          });
          isNewUser = true;
        } else if (!userRecord.emailVerified) {
          userRecord = await db.users.update(userRecord.id, { emailVerified: true }) ?? userRecord;
        }
        const createdSession = await sessions.createSession({
          userId: userRecord.id,
          ...input.ipAddress !== void 0 ? { ipAddress: input.ipAddress } : {},
          ...input.userAgent !== void 0 ? { userAgent: input.userAgent } : {},
          metadata: { authMethod: "magic-link" }
        });
        return {
          user: (0, import_sea_auth.toPublicUser)(userRecord),
          session: createdSession.session,
          token: createdSession.token,
          setCookie: createdSession.setCookie,
          isNewUser,
          ...consumed.redirectTo !== void 0 ? { redirectTo: consumed.redirectTo } : {}
        };
      }
    };
    extensionRef = ext;
    return ext;
  }
  return (0, import_sea_auth.definePlugin)({
    id: "magic-link",
    version: "0.1.0",
    coreVersion: "^0.1.0",
    options,
    validateConfig(opts) {
      if (typeof opts?.sendMagicLink !== "function") {
        throw new import_sea_auth.SeaAuthConfigError(
          "CONFIG_INVALID",
          'Magic Link plugin requires a "sendMagicLink" delivery callback.'
        );
      }
      if (expiresInSeconds < 60 || expiresInSeconds > 86400) {
        throw new import_sea_auth.SeaAuthConfigError(
          "CONFIG_DURATION_INVALID",
          "Magic Link expiresInSeconds must be between 60 and 86400 seconds."
        );
      }
    },
    extend: createExtension,
    routes: [
      {
        method: "POST",
        path: "/magic-link/request",
        handler: async (reqCtx) => {
          const body = await reqCtx.request.json().catch(() => ({}));
          if (typeof body["email"] !== "string") {
            throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", 'Field "email" is required.');
          }
          const result = await extensionRef.request({
            email: body["email"],
            ...typeof body["name"] === "string" ? { name: body["name"] } : {},
            ...typeof body["redirectTo"] === "string" ? { redirectTo: body["redirectTo"] } : {},
            ...reqCtx.ipAddress !== void 0 ? { ipAddress: reqCtx.ipAddress } : {}
          });
          return new Response(JSON.stringify(result), {
            status: 200,
            headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
          });
        }
      },
      {
        method: "POST",
        path: "/magic-link/verify",
        handler: async (reqCtx) => {
          const body = await reqCtx.request.json().catch(() => ({}));
          const token = typeof body["token"] === "string" ? body["token"] : "";
          const result = await extensionRef.verify({
            token,
            ...reqCtx.ipAddress !== void 0 ? { ipAddress: reqCtx.ipAddress } : {},
            ...reqCtx.userAgent !== void 0 ? { userAgent: reqCtx.userAgent } : {}
          });
          return new Response(
            JSON.stringify({
              user: result.user,
              session: result.session,
              isNewUser: result.isNewUser,
              ...result.redirectTo ? { redirectTo: result.redirectTo } : {}
            }),
            {
              status: 200,
              headers: {
                "content-type": "application/json; charset=utf-8",
                "set-cookie": result.setCookie,
                "cache-control": "no-store"
              }
            }
          );
        }
      },
      {
        method: "GET",
        path: "/magic-link/verify",
        handler: async (reqCtx) => {
          const token = reqCtx.url.searchParams.get("token") ?? "";
          const result = await extensionRef.verify({
            token,
            ...reqCtx.ipAddress !== void 0 ? { ipAddress: reqCtx.ipAddress } : {},
            ...reqCtx.userAgent !== void 0 ? { userAgent: reqCtx.userAgent } : {}
          });
          if (result.redirectTo) {
            return new Response(null, {
              status: 302,
              headers: {
                location: result.redirectTo,
                "set-cookie": result.setCookie,
                "cache-control": "no-store"
              }
            });
          }
          return new Response(
            JSON.stringify({ user: result.user, session: result.session, isNewUser: result.isNewUser }),
            {
              status: 200,
              headers: {
                "content-type": "application/json; charset=utf-8",
                "set-cookie": result.setCookie,
                "cache-control": "no-store"
              }
            }
          );
        }
      }
    ]
  });
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  createMemoryMagicLinkStore,
  magicLinkPlugin
});
//# sourceMappingURL=index.cjs.map
