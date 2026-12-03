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
  apiKeysPlugin: () => apiKeysPlugin,
  assertValidPrefix: () => assertValidPrefix,
  createMemoryApiKeyStore: () => createMemoryApiKeyStore,
  extractApiKeyFromHeaders: () => extractApiKeyFromHeaders,
  hasAllApiKeyScopes: () => hasAllApiKeyScopes,
  matchesApiKeyScope: () => matchesApiKeyScope,
  normalizeScopes: () => normalizeScopes,
  toPublicApiKey: () => toPublicApiKey
});
module.exports = __toCommonJS(index_exports);
var import_sea_auth = require("sea-auth");

// src/scopes.ts
var PREFIX_REGEX = /^[a-z0-9_]{2,24}$/;
var SCOPE_REGEX = /^(\*|[a-z0-9_.-]+:(\*|[a-z0-9_.-]+))$/i;
function assertValidPrefix(prefix) {
  const trimmed = prefix.trim();
  if (!PREFIX_REGEX.test(trimmed)) {
    throw new Error(
      `Invalid API key prefix "${prefix}". Prefix must match ${PREFIX_REGEX.source} (e.g. "sa_live_").`
    );
  }
  return trimmed;
}
function normalizeScopes(scopes) {
  if (!scopes || scopes.length === 0) {
    return [];
  }
  const seen = /* @__PURE__ */ new Set();
  const normalized = [];
  for (const raw of scopes) {
    if (typeof raw !== "string") continue;
    const scope = raw.trim();
    if (!scope || !SCOPE_REGEX.test(scope)) {
      throw new Error(
        `Invalid API key scope "${raw}". Expected "resource:action", "resource:*", or "*".`
      );
    }
    if (!seen.has(scope)) {
      seen.add(scope);
      normalized.push(scope);
    }
  }
  return Object.freeze(normalized);
}
function matchesApiKeyScope(grantedScope, requiredPermission) {
  if (grantedScope === "*") return true;
  if (grantedScope === requiredPermission) return true;
  const grantedColon = grantedScope.indexOf(":");
  const requiredColon = requiredPermission.indexOf(":");
  if (grantedColon <= 0 || requiredColon <= 0) {
    return false;
  }
  const grantedResource = grantedScope.slice(0, grantedColon);
  const grantedAction = grantedScope.slice(grantedColon + 1);
  const requiredResource = requiredPermission.slice(0, requiredColon);
  const requiredAction = requiredPermission.slice(requiredColon + 1);
  if (grantedResource !== requiredResource) {
    return false;
  }
  return grantedAction === "*" || grantedAction === requiredAction;
}
function hasAllApiKeyScopes(grantedScopes, requiredPermissions) {
  if (requiredPermissions.length === 0) return true;
  if (grantedScopes.length === 0) return false;
  return requiredPermissions.every(
    (required) => grantedScopes.some((granted) => matchesApiKeyScope(granted, required))
  );
}
function extractApiKeyFromHeaders(input, headerNames = ["x-api-key", "authorization"]) {
  const headers = input instanceof Headers ? input : input.headers;
  for (const name of headerNames) {
    const raw = headers.get(name);
    if (!raw) continue;
    const trimmed = raw.trim();
    if (!trimmed) continue;
    if (name.toLowerCase() === "authorization") {
      if (trimmed.toLowerCase().startsWith("bearer ")) {
        const bearerToken = trimmed.slice(7).trim();
        if (bearerToken.length > 0) return bearerToken;
      }
      continue;
    }
    return trimmed;
  }
  return null;
}

// src/store.ts
function toPublicApiKey(record) {
  return {
    id: record.id,
    name: record.name,
    ownerType: record.ownerType,
    ownerId: record.ownerId,
    ...record.organizationId !== void 0 ? { organizationId: record.organizationId } : {},
    keyPrefix: record.keyPrefix,
    lastFour: record.lastFour,
    scopes: [...record.scopes],
    ...record.metadata !== void 0 ? { metadata: record.metadata } : {},
    ...record.rateLimitPerMinute !== void 0 ? { rateLimitPerMinute: record.rateLimitPerMinute } : {},
    expiresAt: record.expiresAt,
    revokedAt: record.revokedAt,
    lastUsedAt: record.lastUsedAt,
    createdAt: record.createdAt
  };
}
function createMemoryApiKeyStore() {
  const byId = /* @__PURE__ */ new Map();
  const idByHash = /* @__PURE__ */ new Map();
  return {
    create(record) {
      if (byId.has(record.id) || idByHash.has(record.keyHash)) {
        throw new Error(`API key conflict for id "${record.id}".`);
      }
      byId.set(record.id, { ...record, scopes: [...record.scopes] });
      idByHash.set(record.keyHash, record.id);
    },
    findByKeyHash(keyHash) {
      const id = idByHash.get(keyHash);
      if (!id) return null;
      return byId.get(id) ?? null;
    },
    findById(id) {
      return byId.get(id) ?? null;
    },
    listByOwner(ownerType, ownerId) {
      const results = [];
      for (const rec of byId.values()) {
        if (rec.ownerType === ownerType && rec.ownerId === ownerId) {
          results.push(rec);
        }
      }
      return results;
    },
    revoke(id, revokedAt) {
      const existing = byId.get(id);
      if (!existing || existing.revokedAt !== null) {
        return false;
      }
      byId.set(id, { ...existing, revokedAt });
      return true;
    },
    touchLastUsed(id, lastUsedAt) {
      const existing = byId.get(id);
      if (!existing) return;
      byId.set(id, { ...existing, lastUsedAt });
    }
  };
}

// src/index.ts
function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store"
    }
  });
}
function parseCookies(cookieHeader) {
  const map = /* @__PURE__ */ new Map();
  if (!cookieHeader) return map;
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) map.set(key, decodeURIComponent(val));
  }
  return map;
}
async function resolveSessionUserId(headers, ctx) {
  const db = (0, import_sea_auth.isCoreDatabaseAdapter)(ctx.config.database) ? ctx.config.database : void 0;
  if (!db) return null;
  const cookieName = ctx.config.cookie.name;
  const cookies = parseCookies((0, import_sea_auth.readHeader)(headers, "cookie") ?? null);
  let rawToken = cookies.get(`__Host-${cookieName}`) ?? cookies.get(cookieName) ?? null;
  if (!rawToken && ctx.config.session.allowBearerToken) {
    const authz = (0, import_sea_auth.readHeader)(headers, "authorization");
    if (authz && authz.toLowerCase().startsWith("bearer ")) {
      rawToken = authz.slice(7).trim();
    }
  }
  if (!rawToken) return null;
  const verifier = ctx.config.session.hashVerifier ? (0, import_sea_auth.hashTokenVerifier)(rawToken) : rawToken;
  const session = await db.sessions.findByTokenHash(verifier);
  if (!session || session.revokedAt !== null || session.expiresAt.getTime() <= Date.now()) {
    return null;
  }
  const user = await db.users.findById(session.userId);
  return user ? user.id : null;
}
function apiKeysPlugin(options = {}) {
  const defaultPrefix = assertValidPrefix(options.prefix ?? "sa_live_");
  const secretBytes = options.secretBytes ?? 32;
  const maxKeysPerOwner = options.maxKeysPerOwner ?? 50;
  const defaultRpm = options.defaultRateLimitPerMinute ?? 120;
  const store = options.store ?? createMemoryApiKeyStore();
  const rateLimitStore = options.rateLimitStore ?? new import_sea_auth.MemoryRateLimitStore();
  const enforceRbac = options.enforceRbac !== false;
  const verifyScopesOnCreate = options.verifyScopesOnCreate !== false;
  const enableRoutes = options.enableRoutes !== false;
  let runtimeCtx;
  let extensionRef;
  function requireContext() {
    if (!runtimeCtx) {
      throw new import_sea_auth.SeaAuthConfigError("ENGINE_NOT_INITIALIZED", "API Keys plugin is not initialized.");
    }
    return runtimeCtx;
  }
  function resolveRbacEvaluator(override) {
    if (override) return override;
    if (options.rbac) return options.rbac;
    const fromPlugin = runtimeCtx?.getExtension("rbac");
    return fromPlugin;
  }
  function buildExtension(ctx) {
    runtimeCtx = ctx;
    const ext = {
      async createKey(input) {
        const currentCtx = requireContext();
        const name = typeof input.name === "string" ? input.name.trim() : "";
        if (name.length < 1 || name.length > 120) {
          throw new import_sea_auth.SeaAuthValidationError(
            "VALIDATION_FAILED",
            'API key "name" must be between 1 and 120 characters.'
          );
        }
        const ownerId = typeof input.ownerId === "string" ? input.ownerId.trim() : "";
        if (!ownerId) {
          throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", 'API key "ownerId" is required.');
        }
        const ownerType = input.ownerType ?? "user";
        let normalizedPrefix;
        try {
          normalizedPrefix = input.prefix !== void 0 ? assertValidPrefix(input.prefix) : defaultPrefix;
        } catch (err) {
          throw new import_sea_auth.SeaAuthValidationError(
            "VALIDATION_FAILED",
            err instanceof Error ? err.message : "Invalid API key prefix."
          );
        }
        let scopes;
        try {
          scopes = normalizeScopes(input.scopes);
        } catch (err) {
          throw new import_sea_auth.SeaAuthValidationError(
            "VALIDATION_FAILED",
            err instanceof Error ? err.message : "Invalid API key scopes."
          );
        }
        const existingKeys = await store.listByOwner(ownerType, ownerId);
        const activeCount = existingKeys.filter((k) => k.revokedAt === null).length;
        if (activeCount >= maxKeysPerOwner) {
          throw new import_sea_auth.SeaAuthValidationError(
            "VALIDATION_FAILED",
            `Active API key limit reached (${maxKeysPerOwner}) for this owner.`
          );
        }
        if (verifyScopesOnCreate && ownerType === "user" && scopes.length > 0 && input.organizationId !== void 0) {
          const rbac = resolveRbacEvaluator();
          if (rbac) {
            for (const scope of scopes) {
              const decision = await rbac.evaluate({
                userId: ownerId,
                organizationId: input.organizationId,
                permission: scope
              });
              if (!decision.allowed) {
                throw new import_sea_auth.SeaAuthAuthorizationError(
                  "AUTHZ_FORBIDDEN",
                  `Owner lacks permission "${scope}" in organization "${input.organizationId}".`
                );
              }
            }
          }
        }
        if (input.expiresInSeconds !== void 0 && input.expiresInSeconds !== null && (!Number.isFinite(input.expiresInSeconds) || input.expiresInSeconds < 60)) {
          throw new import_sea_auth.SeaAuthValidationError(
            "VALIDATION_FAILED",
            "expiresInSeconds must be null or at least 60 seconds."
          );
        }
        const rawSecret = (0, import_sea_auth.generateSecureToken)(secretBytes);
        const rawKey = `${normalizedPrefix}${rawSecret}`;
        const keyHash = (0, import_sea_auth.hashTokenVerifier)(rawKey);
        const keyPrefix = rawKey.slice(0, Math.min(rawKey.length, normalizedPrefix.length + 6));
        const lastFour = rawKey.slice(-4);
        const now = /* @__PURE__ */ new Date();
        const expiresAt = input.expiresInSeconds !== void 0 && input.expiresInSeconds !== null ? new Date(now.getTime() + input.expiresInSeconds * 1e3) : null;
        const record = {
          id: (0, import_sea_auth.generateId)("key"),
          name,
          ownerType,
          ownerId,
          ...input.organizationId !== void 0 ? { organizationId: input.organizationId } : {},
          keyPrefix,
          lastFour,
          keyHash,
          scopes,
          ...input.metadata !== void 0 ? { metadata: input.metadata } : {},
          ...input.rateLimitPerMinute !== void 0 ? { rateLimitPerMinute: input.rateLimitPerMinute } : {},
          expiresAt,
          revokedAt: null,
          lastUsedAt: null,
          createdAt: now
        };
        await store.create(record);
        await currentCtx.events.emit("api_key:created", {
          keyId: record.id,
          ownerType: record.ownerType,
          ownerId: record.ownerId,
          ...record.organizationId !== void 0 ? { organizationId: record.organizationId } : {},
          keyPrefix: record.keyPrefix,
          scopes: record.scopes,
          timestamp: now.getTime()
        });
        return {
          apiKey: toPublicApiKey(record),
          key: rawKey
        };
      },
      async verifyKey(input) {
        const currentCtx = requireContext();
        const rawKey = typeof input.key === "string" ? input.key.trim() : "";
        if (rawKey.length < 24 || rawKey.length > 256 || /\s/.test(rawKey)) {
          await currentCtx.events.emit("api_key:rejected", {
            reason: "invalid_format",
            timestamp: Date.now()
          });
          return {
            valid: false,
            reason: "invalid_format",
            message: "Malformed API key format."
          };
        }
        const candidateHash = (0, import_sea_auth.hashTokenVerifier)(rawKey);
        const record = await store.findByKeyHash(candidateHash);
        if (!record || !(0, import_sea_auth.constantTimeEqual)(record.keyHash, candidateHash)) {
          await currentCtx.events.emit("api_key:rejected", {
            reason: "not_found",
            keyPrefix: rawKey.slice(0, Math.min(rawKey.length, 14)),
            timestamp: Date.now()
          });
          return {
            valid: false,
            reason: "not_found",
            message: "API key is invalid."
          };
        }
        const publicRecord = toPublicApiKey(record);
        if (record.revokedAt !== null) {
          await currentCtx.events.emit("api_key:rejected", {
            keyId: record.id,
            reason: "revoked",
            keyPrefix: record.keyPrefix,
            timestamp: Date.now()
          });
          return {
            valid: false,
            reason: "revoked",
            message: "API key has been revoked.",
            apiKey: publicRecord
          };
        }
        const now = /* @__PURE__ */ new Date();
        if (record.expiresAt !== null && record.expiresAt.getTime() <= now.getTime()) {
          await currentCtx.events.emit("api_key:rejected", {
            keyId: record.id,
            reason: "expired",
            keyPrefix: record.keyPrefix,
            timestamp: now.getTime()
          });
          return {
            valid: false,
            reason: "expired",
            message: "API key has expired.",
            apiKey: publicRecord
          };
        }
        if (record.organizationId !== void 0 && input.organizationId !== void 0 && record.organizationId !== input.organizationId) {
          await currentCtx.events.emit("api_key:rejected", {
            keyId: record.id,
            reason: "organization_mismatch",
            keyPrefix: record.keyPrefix,
            timestamp: now.getTime()
          });
          return {
            valid: false,
            reason: "organization_mismatch",
            message: "API key is not authorized for the target organization.",
            apiKey: publicRecord
          };
        }
        let rateLimitRemaining;
        if (!input.skipRateLimit) {
          const rpm = record.rateLimitPerMinute ?? defaultRpm;
          const hit = await rateLimitStore.increment(`api-key:${record.id}`, 60, rpm);
          rateLimitRemaining = hit.remaining;
          if (!hit.allowed) {
            await currentCtx.events.emit("api_key:rejected", {
              keyId: record.id,
              reason: "rate_limited",
              keyPrefix: record.keyPrefix,
              timestamp: now.getTime()
            });
            return {
              valid: false,
              reason: "rate_limited",
              message: "API key rate limit exceeded.",
              apiKey: publicRecord,
              retryAfterSeconds: hit.retryAfterSeconds
            };
          }
        }
        const requiredPermissions = input.requiredPermissions ?? [];
        if (requiredPermissions.length > 0) {
          if (!hasAllApiKeyScopes(record.scopes, requiredPermissions)) {
            await currentCtx.events.emit("api_key:rejected", {
              keyId: record.id,
              reason: "insufficient_scope",
              keyPrefix: record.keyPrefix,
              timestamp: now.getTime()
            });
            return {
              valid: false,
              reason: "insufficient_scope",
              message: "API key does not include the required permission scopes.",
              apiKey: publicRecord
            };
          }
          if (enforceRbac && record.ownerType === "user") {
            const rbac = resolveRbacEvaluator(input.rbac);
            if (rbac) {
              const orgContext = input.organizationId ?? record.organizationId;
              for (const permission of requiredPermissions) {
                const decision = await rbac.evaluate({
                  userId: record.ownerId,
                  permission,
                  ...orgContext !== void 0 ? { organizationId: orgContext } : {},
                  ...input.resource !== void 0 ? { resource: input.resource } : {}
                });
                if (!decision.allowed) {
                  await currentCtx.events.emit("api_key:rejected", {
                    keyId: record.id,
                    reason: "rbac_denied",
                    keyPrefix: record.keyPrefix,
                    timestamp: now.getTime()
                  });
                  return {
                    valid: false,
                    reason: "rbac_denied",
                    message: decision.reason ?? "RBAC denied the requested permission.",
                    apiKey: publicRecord
                  };
                }
              }
            }
          }
        }
        await store.touchLastUsed(record.id, now);
        const refreshed = { ...publicRecord, lastUsedAt: now };
        await currentCtx.events.emit("api_key:verified", {
          keyId: record.id,
          ownerType: record.ownerType,
          ownerId: record.ownerId,
          ...record.organizationId !== void 0 ? { organizationId: record.organizationId } : {},
          timestamp: now.getTime()
        });
        return {
          valid: true,
          apiKey: refreshed,
          ...rateLimitRemaining !== void 0 ? { rateLimitRemaining } : {}
        };
      },
      async authenticateRequest(request, verifyOptions) {
        const extracted = extractApiKeyFromHeaders(request);
        if (!extracted) {
          return {
            valid: false,
            reason: "invalid_format",
            message: "Missing API key header (X-API-Key or Authorization Bearer)."
          };
        }
        return ext.verifyKey({
          key: extracted,
          ...verifyOptions ?? {}
        });
      },
      async listKeys(input) {
        requireContext();
        const records = await store.listByOwner(input.ownerType ?? "user", input.ownerId);
        return records.map(toPublicApiKey);
      },
      async revokeKey(input) {
        const currentCtx = requireContext();
        const existing = await store.findById(input.id);
        if (!existing) return false;
        if (input.ownerId !== void 0 && existing.ownerId !== input.ownerId) {
          throw new import_sea_auth.SeaAuthAuthorizationError(
            "AUTHZ_FORBIDDEN",
            "You do not have permission to revoke this API key."
          );
        }
        if (input.ownerType !== void 0 && existing.ownerType !== input.ownerType) {
          throw new import_sea_auth.SeaAuthAuthorizationError(
            "AUTHZ_FORBIDDEN",
            "API key owner type mismatch."
          );
        }
        const now = /* @__PURE__ */ new Date();
        const revoked = await store.revoke(existing.id, now);
        if (revoked) {
          await currentCtx.events.emit("api_key:revoked", {
            keyId: existing.id,
            ownerId: existing.ownerId,
            timestamp: now.getTime()
          });
        }
        return revoked;
      },
      async rotateKey(input) {
        const currentCtx = requireContext();
        const existing = await store.findById(input.id);
        if (!existing) {
          throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_TOKEN_INVALID", "API key not found.");
        }
        if (existing.ownerId !== input.ownerId) {
          throw new import_sea_auth.SeaAuthAuthorizationError(
            "AUTHZ_FORBIDDEN",
            "You do not have permission to rotate this API key."
          );
        }
        if (input.ownerType !== void 0 && existing.ownerType !== input.ownerType) {
          throw new import_sea_auth.SeaAuthAuthorizationError("AUTHZ_FORBIDDEN", "API key owner type mismatch.");
        }
        if (existing.revokedAt !== null) {
          throw new import_sea_auth.SeaAuthValidationError(
            "VALIDATION_FAILED",
            "Cannot rotate an already revoked API key."
          );
        }
        const inferredPrefix = existing.keyPrefix.replace(/[A-Za-z0-9_-]{1,6}$/, "");
        const safePrefix = /^[a-z0-9_]{2,24}$/.test(inferredPrefix) ? inferredPrefix : defaultPrefix;
        const remainingLifetime = input.expiresInSeconds !== void 0 ? input.expiresInSeconds : existing.expiresAt !== null ? Math.max(60, Math.ceil((existing.expiresAt.getTime() - Date.now()) / 1e3)) : null;
        await store.revoke(existing.id, /* @__PURE__ */ new Date());
        const created = await ext.createKey({
          name: existing.name,
          ownerType: existing.ownerType,
          ownerId: existing.ownerId,
          ...existing.organizationId !== void 0 ? { organizationId: existing.organizationId } : {},
          prefix: safePrefix,
          scopes: existing.scopes,
          expiresInSeconds: remainingLifetime,
          ...existing.rateLimitPerMinute !== void 0 ? { rateLimitPerMinute: existing.rateLimitPerMinute } : {},
          ...existing.metadata !== void 0 ? { metadata: existing.metadata } : {}
        });
        await currentCtx.events.emit("api_key:rotated", {
          previousKeyId: existing.id,
          newKeyId: created.apiKey.id,
          ownerId: existing.ownerId,
          timestamp: Date.now()
        });
        return created;
      }
    };
    extensionRef = ext;
    return ext;
  }
  const routes = enableRoutes ? [
    {
      method: "GET",
      path: "/api-keys",
      requireAuth: true,
      description: "List active and revoked API keys owned by the authenticated user",
      handler: async (reqCtx, pluginCtx) => {
        const userId = await resolveSessionUserId(reqCtx.headers, pluginCtx);
        if (!userId) {
          throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_SESSION_NOT_FOUND");
        }
        const keys = await extensionRef.listKeys({ ownerId: userId, ownerType: "user" });
        return jsonResponse({ keys }, 200);
      }
    },
    {
      method: "POST",
      path: "/api-keys",
      requireAuth: true,
      description: "Create a Personal Access Token for the authenticated user",
      handler: async (reqCtx, pluginCtx) => {
        const userId = await resolveSessionUserId(reqCtx.headers, pluginCtx);
        if (!userId) {
          throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_SESSION_NOT_FOUND");
        }
        const body = await reqCtx.request.json().catch(() => ({}));
        const name = typeof body["name"] === "string" ? body["name"] : "";
        const scopes = Array.isArray(body["scopes"]) ? body["scopes"].filter((s) => typeof s === "string") : void 0;
        const created = await extensionRef.createKey({
          name,
          ownerType: "user",
          ownerId: userId,
          ...typeof body["organizationId"] === "string" ? { organizationId: body["organizationId"] } : {},
          ...typeof body["prefix"] === "string" ? { prefix: body["prefix"] } : {},
          ...scopes !== void 0 ? { scopes } : {},
          ...typeof body["expiresInSeconds"] === "number" ? { expiresInSeconds: body["expiresInSeconds"] } : {}
        });
        return jsonResponse(created, 201);
      }
    },
    {
      method: "POST",
      path: "/api-keys/revoke",
      requireAuth: true,
      description: "Revoke an API key owned by the authenticated user",
      handler: async (reqCtx, pluginCtx) => {
        const userId = await resolveSessionUserId(reqCtx.headers, pluginCtx);
        if (!userId) {
          throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_SESSION_NOT_FOUND");
        }
        const body = await reqCtx.request.json().catch(() => ({}));
        if (typeof body["id"] !== "string" || !body["id"].trim()) {
          throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", 'Field "id" is required.');
        }
        const revoked = await extensionRef.revokeKey({
          id: body["id"].trim(),
          ownerId: userId,
          ownerType: "user"
        });
        return jsonResponse({ revoked }, 200);
      }
    },
    {
      method: "POST",
      path: "/api-keys/rotate",
      requireAuth: true,
      description: "Atomically revoke an existing API key and issue a replacement key",
      handler: async (reqCtx, pluginCtx) => {
        const userId = await resolveSessionUserId(reqCtx.headers, pluginCtx);
        if (!userId) {
          throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_SESSION_NOT_FOUND");
        }
        const body = await reqCtx.request.json().catch(() => ({}));
        if (typeof body["id"] !== "string" || !body["id"].trim()) {
          throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", 'Field "id" is required.');
        }
        const rotated = await extensionRef.rotateKey({
          id: body["id"].trim(),
          ownerId: userId,
          ownerType: "user"
        });
        return jsonResponse(rotated, 200);
      }
    },
    {
      method: "POST",
      path: "/api-keys/verify",
      description: "Verify an API key and optional required permission scopes",
      handler: async (reqCtx) => {
        const body = await reqCtx.request.json().catch(() => ({}));
        const fromHeader = extractApiKeyFromHeaders(reqCtx.headers);
        const rawKey = typeof body["key"] === "string" ? body["key"] : fromHeader ?? "";
        const requiredPermissions = Array.isArray(body["requiredPermissions"]) ? body["requiredPermissions"].filter((p) => typeof p === "string") : void 0;
        const verification = await extensionRef.verifyKey({
          key: rawKey,
          ...requiredPermissions !== void 0 ? { requiredPermissions } : {},
          ...typeof body["organizationId"] === "string" ? { organizationId: body["organizationId"] } : {}
        });
        const status = verification.valid ? 200 : verification.reason === "rate_limited" ? 429 : verification.reason === "insufficient_scope" || verification.reason === "rbac_denied" || verification.reason === "organization_mismatch" ? 403 : 401;
        return jsonResponse(verification, status);
      }
    }
  ] : [];
  return (0, import_sea_auth.definePlugin)({
    id: "api-keys",
    version: "0.1.0",
    coreVersion: "^0.1.0",
    options,
    validateConfig(opts) {
      if (opts.prefix !== void 0) {
        assertValidPrefix(opts.prefix);
      }
      if (opts.secretBytes !== void 0 && (opts.secretBytes < 16 || opts.secretBytes > 128)) {
        throw new import_sea_auth.SeaAuthConfigError(
          "CONFIG_INVALID",
          "API key secretBytes must be between 16 and 128."
        );
      }
    },
    extend: buildExtension,
    routes
  });
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  apiKeysPlugin,
  assertValidPrefix,
  createMemoryApiKeyStore,
  extractApiKeyFromHeaders,
  hasAllApiKeyScopes,
  matchesApiKeyScope,
  normalizeScopes,
  toPublicApiKey
});
//# sourceMappingURL=index.cjs.map
