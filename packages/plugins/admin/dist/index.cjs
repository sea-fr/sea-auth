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
  adminPlugin: () => adminPlugin
});
module.exports = __toCommonJS(index_exports);
var import_sea_auth = require("sea-auth");
var DEFAULT_ROLE_RANKS = {
  superadmin: 1e3,
  owner: 100,
  admin: 80,
  staff: 60,
  member: 40,
  viewer: 10,
  user: 10
};
function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...extraHeaders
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
function extractRawToken(headers, ctx) {
  const cookieName = ctx.config.cookie.name;
  const cookies = parseCookies((0, import_sea_auth.readHeader)(headers, "cookie") ?? null);
  let raw = cookies.get(`__Host-${cookieName}`) ?? cookies.get(cookieName) ?? null;
  if (!raw && ctx.config.session.allowBearerToken) {
    const authz = (0, import_sea_auth.readHeader)(headers, "authorization");
    if (authz && authz.toLowerCase().startsWith("bearer ")) {
      raw = authz.slice(7).trim();
    }
  }
  return raw;
}
function readBanFromUser(user) {
  const meta = user.metadata ?? {};
  const bannedFlag = meta["banned"] === true;
  if (!bannedFlag) {
    return { banned: false };
  }
  const expiresStr = typeof meta["banExpiresAt"] === "string" ? meta["banExpiresAt"] : null;
  if (expiresStr) {
    const expMs = Date.parse(expiresStr);
    if (Number.isFinite(expMs) && expMs <= Date.now()) {
      return { banned: false };
    }
  }
  return {
    banned: true,
    ...typeof meta["banReason"] === "string" ? { reason: meta["banReason"] } : {},
    ...typeof meta["bannedBy"] === "string" ? { bannedBy: meta["bannedBy"] } : {},
    ...typeof meta["bannedAt"] === "string" ? { bannedAt: meta["bannedAt"] } : {},
    banExpiresAt: expiresStr
  };
}
function readImpersonationClaims(session) {
  const meta = session.metadata;
  if (!meta || meta["isImpersonating"] !== true || typeof meta["impersonatedBy"] !== "string") {
    return null;
  }
  return {
    isImpersonating: true,
    impersonatedBy: meta["impersonatedBy"],
    impersonatorEmail: typeof meta["impersonatorEmail"] === "string" ? meta["impersonatorEmail"] : "unknown",
    impersonationReason: typeof meta["impersonationReason"] === "string" ? meta["impersonationReason"] : "support",
    impersonationStartedAt: typeof meta["impersonationStartedAt"] === "string" ? meta["impersonationStartedAt"] : session.createdAt.toISOString(),
    impersonationExpiresAt: typeof meta["impersonationExpiresAt"] === "string" ? meta["impersonationExpiresAt"] : session.absoluteExpiresAt.toISOString(),
    ...typeof meta["impersonatorSessionId"] === "string" ? { impersonatorSessionId: meta["impersonatorSessionId"] } : {}
  };
}
function adminPlugin(options = {}) {
  const roleRanks = {
    ...DEFAULT_ROLE_RANKS,
    ...options.roleRanks ?? {}
  };
  const adminRolesSet = new Set(options.adminRoles ?? ["admin", "owner", "superadmin"]);
  const adminUserIdsSet = new Set(options.adminUserIds ?? []);
  const defaultImpSeconds = Math.min(Math.max(options.defaultImpersonationSeconds ?? 900, 60), 3600);
  const maxImpSeconds = Math.min(Math.max(options.maxImpersonationSeconds ?? 3600, 60), 7200);
  const enableRoutes = options.enableRoutes !== false;
  let runtimeCtx;
  let extensionRef;
  function requireRuntime() {
    if (!runtimeCtx) {
      throw new import_sea_auth.SeaAuthConfigError("ENGINE_NOT_INITIALIZED", "Admin plugin is not initialized.");
    }
    const db = runtimeCtx.config.database;
    if (!(0, import_sea_auth.isCoreDatabaseAdapter)(db)) {
      throw new import_sea_auth.SeaAuthError("DATABASE_NOT_CONFIGURED", "Admin plugin requires a CoreDatabaseAdapter.");
    }
    return { ctx: runtimeCtx, db };
  }
  function rankOf(role) {
    return roleRanks[role] ?? 10;
  }
  async function resolveRole(userId) {
    if (options.resolveUserRole) {
      return options.resolveUserRole(userId);
    }
    if (adminUserIdsSet.has(userId)) {
      return "superadmin";
    }
    const { ctx, db } = requireRuntime();
    const rbacExt = ctx.getExtension("rbac");
    if (rbacExt?.engine?.getSystemRoles) {
      const sysRoles = await rbacExt.engine.getSystemRoles(userId);
      if (sysRoles.length > 0) {
        let best = sysRoles[0];
        for (const r of sysRoles) {
          if (rankOf(r) > rankOf(best)) best = r;
        }
        return best;
      }
    }
    const user = await db.users.findById(userId);
    const metaRole = user?.metadata?.["role"];
    return typeof metaRole === "string" && metaRole.trim() ? metaRole.trim() : "user";
  }
  async function assertAdminAuthority(params) {
    const { db } = requireRuntime();
    const actorUser = await db.users.findById(params.actorId);
    if (!actorUser) {
      throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_USER_NOT_FOUND");
    }
    if (readBanFromUser(actorUser).banned) {
      throw new import_sea_auth.SeaAuthAuthorizationError("AUTHZ_FORBIDDEN", "Suspended accounts cannot perform admin actions.");
    }
    if (params.actorSessionId) {
      const actorSession = await db.sessions.findById(params.actorSessionId);
      if (actorSession && readImpersonationClaims(actorSession) !== null) {
        throw new import_sea_auth.SeaAuthSecurityError(
          "SECURITY_SUSPICIOUS_ACTIVITY",
          "Chained or privileged admin actions are strictly forbidden inside an impersonation session."
        );
      }
    }
    const actorRole = await resolveRole(params.actorId);
    if (!adminRolesSet.has(actorRole)) {
      throw new import_sea_auth.SeaAuthAuthorizationError(
        "AUTHZ_FORBIDDEN",
        "Administrator role is required to perform this action."
      );
    }
    const actorRank = rankOf(actorRole);
    if (params.targetUserId !== void 0) {
      if (!params.allowSameUser && params.actorId === params.targetUserId) {
        throw new import_sea_auth.SeaAuthAuthorizationError(
          "AUTHZ_FORBIDDEN",
          "Administrators cannot execute this privileged operation on themselves."
        );
      }
      const targetUser = await db.users.findById(params.targetUserId);
      if (!targetUser) {
        throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_USER_NOT_FOUND");
      }
      const targetRole = await resolveRole(params.targetUserId);
      const targetRank = rankOf(targetRole);
      if (targetRank >= actorRank) {
        throw new import_sea_auth.SeaAuthAuthorizationError(
          "AUTHZ_FORBIDDEN",
          `Cannot target user "${params.targetUserId}" with equal or higher role rank (${targetRole}).`
        );
      }
    }
    if (params.newRoleToAssign !== void 0) {
      const nextRank = rankOf(params.newRoleToAssign);
      if (nextRank >= actorRank && actorRole !== "superadmin") {
        throw new import_sea_auth.SeaAuthAuthorizationError(
          "AUTHZ_FORBIDDEN",
          `Cannot assign role "${params.newRoleToAssign}" equal to or exceeding your own rank.`
        );
      }
    }
    return { actorUser, actorRole, actorRank };
  }
  async function resolveSessionFromHeaders(headers, ctx) {
    const db = ctx.config.database;
    if (!(0, import_sea_auth.isCoreDatabaseAdapter)(db)) return null;
    const raw = extractRawToken(headers, ctx);
    if (!raw) return null;
    const verifier = ctx.config.session.hashVerifier ? (0, import_sea_auth.hashTokenVerifier)(raw) : raw;
    const session = await db.sessions.findByTokenHash(verifier);
    if (!session || session.revokedAt !== null || session.expiresAt.getTime() <= Date.now() || session.absoluteExpiresAt.getTime() <= Date.now()) {
      return null;
    }
    const user = await db.users.findById(session.userId);
    if (!user) return null;
    return { user, session };
  }
  function createExtension(ctx) {
    runtimeCtx = ctx;
    const ext = {
      async getUserRole(userId) {
        return resolveRole(userId);
      },
      async getUserBanStatus(userId) {
        const { db } = requireRuntime();
        const user = await db.users.findById(userId);
        if (!user) {
          throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_USER_NOT_FOUND");
        }
        return readBanFromUser(user);
      },
      async banUser(input) {
        const { ctx: currentCtx, db } = requireRuntime();
        const reason = input.reason.trim();
        if (!reason) {
          throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", "Ban reason is required.");
        }
        await assertAdminAuthority({
          actorId: input.actorId,
          ...input.actorSessionId !== void 0 ? { actorSessionId: input.actorSessionId } : {},
          targetUserId: input.targetUserId
        });
        const target = await db.users.findById(input.targetUserId);
        const now = /* @__PURE__ */ new Date();
        const banExpiresAt = input.expiresInSeconds !== void 0 ? new Date(now.getTime() + input.expiresInSeconds * 1e3).toISOString() : null;
        const updated = await db.users.update(input.targetUserId, {
          metadata: {
            ...target.metadata ?? {},
            banned: true,
            banReason: reason,
            bannedBy: input.actorId,
            bannedAt: now.toISOString(),
            banExpiresAt
          }
        });
        const revokedSessions = await db.sessions.deleteByUserId(input.targetUserId);
        await currentCtx.events.emit("admin:user_banned", {
          actorId: input.actorId,
          targetUserId: input.targetUserId,
          reason,
          revokedSessions,
          ...input.ipAddress !== void 0 ? { ipAddress: input.ipAddress } : {},
          timestamp: Date.now()
        });
        return {
          user: (0, import_sea_auth.toPublicUser)(updated),
          role: await resolveRole(updated.id),
          ban: readBanFromUser(updated)
        };
      },
      async unbanUser(input) {
        const { ctx: currentCtx, db } = requireRuntime();
        await assertAdminAuthority({
          actorId: input.actorId,
          ...input.actorSessionId !== void 0 ? { actorSessionId: input.actorSessionId } : {},
          targetUserId: input.targetUserId
        });
        const target = await db.users.findById(input.targetUserId);
        const nextMeta = { ...target.metadata ?? {} };
        delete nextMeta["banned"];
        delete nextMeta["banReason"];
        delete nextMeta["bannedBy"];
        delete nextMeta["bannedAt"];
        delete nextMeta["banExpiresAt"];
        const updated = await db.users.update(input.targetUserId, {
          metadata: nextMeta
        });
        await currentCtx.events.emit("admin:user_unbanned", {
          actorId: input.actorId,
          targetUserId: input.targetUserId,
          ...input.ipAddress !== void 0 ? { ipAddress: input.ipAddress } : {},
          timestamp: Date.now()
        });
        return {
          user: (0, import_sea_auth.toPublicUser)(updated),
          role: await resolveRole(updated.id),
          ban: { banned: false }
        };
      },
      async setUserRole(input) {
        const { ctx: currentCtx, db } = requireRuntime();
        const role = input.role.trim();
        if (!role) {
          throw new import_sea_auth.SeaAuthValidationError("VALIDATION_FAILED", "Role name is required.");
        }
        await assertAdminAuthority({
          actorId: input.actorId,
          ...input.actorSessionId !== void 0 ? { actorSessionId: input.actorSessionId } : {},
          targetUserId: input.targetUserId,
          newRoleToAssign: role
        });
        const target = await db.users.findById(input.targetUserId);
        const previousRole = await resolveRole(input.targetUserId);
        const rbacExt = currentCtx.getExtension("rbac");
        if (rbacExt?.engine?.setSystemRoles) {
          await rbacExt.engine.setSystemRoles(input.targetUserId, [role]);
        }
        const updated = await db.users.update(input.targetUserId, {
          metadata: {
            ...target.metadata ?? {},
            role
          }
        });
        await currentCtx.events.emit("admin:user_role_updated", {
          actorId: input.actorId,
          targetUserId: input.targetUserId,
          previousRole,
          newRole: role,
          ...input.ipAddress !== void 0 ? { ipAddress: input.ipAddress } : {},
          timestamp: Date.now()
        });
        return {
          user: (0, import_sea_auth.toPublicUser)(updated),
          role,
          ban: readBanFromUser(updated)
        };
      },
      async revokeUserSessions(input) {
        const { ctx: currentCtx, db } = requireRuntime();
        await assertAdminAuthority({
          actorId: input.actorId,
          ...input.actorSessionId !== void 0 ? { actorSessionId: input.actorSessionId } : {},
          targetUserId: input.targetUserId
        });
        const revokedCount = await db.sessions.deleteByUserId(input.targetUserId);
        await currentCtx.events.emit("admin:sessions_revoked", {
          actorId: input.actorId,
          targetUserId: input.targetUserId,
          revokedCount,
          ...input.ipAddress !== void 0 ? { ipAddress: input.ipAddress } : {},
          timestamp: Date.now()
        });
        return revokedCount;
      },
      async deleteUser(input) {
        const { ctx: currentCtx, db } = requireRuntime();
        await assertAdminAuthority({
          actorId: input.actorId,
          ...input.actorSessionId !== void 0 ? { actorSessionId: input.actorSessionId } : {},
          targetUserId: input.targetUserId
        });
        await db.sessions.deleteByUserId(input.targetUserId);
        if (db.accounts) {
          await db.accounts.deleteByUserId(input.targetUserId);
        }
        const deleted = await db.users.delete(input.targetUserId);
        if (deleted) {
          await currentCtx.events.emit("admin:user_deleted", {
            actorId: input.actorId,
            targetUserId: input.targetUserId,
            ...input.ipAddress !== void 0 ? { ipAddress: input.ipAddress } : {},
            timestamp: Date.now()
          });
        }
        return deleted;
      },
      async startImpersonation(input) {
        const { ctx: currentCtx, db } = requireRuntime();
        const reason = input.reason.trim();
        if (reason.length < 3) {
          throw new import_sea_auth.SeaAuthValidationError(
            "VALIDATION_FAILED",
            "Impersonation requires an explicit audit reason."
          );
        }
        const { actorUser } = await assertAdminAuthority({
          actorId: input.actorId,
          ...input.actorSessionId !== void 0 ? { actorSessionId: input.actorSessionId } : {},
          targetUserId: input.targetUserId
        });
        const targetUser = await db.users.findById(input.targetUserId);
        if (readBanFromUser(targetUser).banned) {
          throw new import_sea_auth.SeaAuthAuthorizationError(
            "AUTHZ_FORBIDDEN",
            "Cannot impersonate a banned or suspended user."
          );
        }
        const requestedSec = input.durationSeconds ?? defaultImpSeconds;
        if (!Number.isFinite(requestedSec) || requestedSec < 60 || requestedSec > maxImpSeconds) {
          throw new import_sea_auth.SeaAuthValidationError(
            "VALIDATION_FAILED",
            `Impersonation durationSeconds must be between 60 and ${maxImpSeconds} seconds.`
          );
        }
        const nowMs = Date.now();
        const ttlSec = Math.floor(requestedSec);
        const expiresAt = new Date(nowMs + ttlSec * 1e3);
        const rawToken = (0, import_sea_auth.generateSecureToken)(32);
        const tokenHash = currentCtx.config.session.hashVerifier ? (0, import_sea_auth.hashTokenVerifier)(rawToken) : rawToken;
        const claims = {
          isImpersonating: true,
          impersonatedBy: actorUser.id,
          impersonatorEmail: actorUser.email,
          impersonationReason: reason,
          impersonationStartedAt: new Date(nowMs).toISOString(),
          impersonationExpiresAt: expiresAt.toISOString(),
          ...input.actorSessionId !== void 0 ? { impersonatorSessionId: input.actorSessionId } : {}
        };
        const created = await db.sessions.create({
          id: (0, import_sea_auth.generateId)("ses"),
          userId: targetUser.id,
          tokenHash,
          expiresAt,
          // Non-extendable strict upper bound even under sliding session refresh
          absoluteExpiresAt: expiresAt,
          ipAddress: input.ipAddress ?? null,
          userAgent: input.userAgent ?? null,
          device: (0, import_sea_auth.parseDeviceInfo)(input.userAgent),
          metadata: {
            authMethod: "admin:impersonation",
            ...claims
          }
        });
        const setCookie = (0, import_sea_auth.serializeSessionCookie)(rawToken, currentCtx.config.cookie, ttlSec);
        await currentCtx.events.emit("admin:impersonation_started", {
          actorId: actorUser.id,
          targetUserId: targetUser.id,
          sessionId: created.id,
          reason,
          expiresAt: expiresAt.toISOString(),
          ...input.ipAddress !== void 0 ? { ipAddress: input.ipAddress } : {},
          timestamp: nowMs
        });
        return {
          targetUser: (0, import_sea_auth.toPublicUser)(targetUser),
          session: (0, import_sea_auth.toPublicSession)(created, true),
          token: rawToken,
          setCookie,
          claims
        };
      },
      async stopImpersonation(input) {
        const { ctx: currentCtx, db } = requireRuntime();
        const clearCookie = (0, import_sea_auth.serializeClearCookie)(currentCtx.config.cookie);
        let record = null;
        if (input.sessionToken) {
          const verifier = currentCtx.config.session.hashVerifier ? (0, import_sea_auth.hashTokenVerifier)(input.sessionToken.trim()) : input.sessionToken.trim();
          record = await db.sessions.findByTokenHash(verifier);
        } else if (input.sessionId) {
          record = await db.sessions.findById(input.sessionId);
        }
        if (!record) {
          return { stopped: false, clearCookie };
        }
        const claims = readImpersonationClaims(record);
        if (!claims) {
          throw new import_sea_auth.SeaAuthValidationError(
            "VALIDATION_FAILED",
            "Active session is not an impersonation session."
          );
        }
        await db.sessions.delete(record.id);
        await currentCtx.events.emit("admin:impersonation_stopped", {
          actorId: claims.impersonatedBy,
          targetUserId: record.userId,
          sessionId: record.id,
          ...input.ipAddress !== void 0 ? { ipAddress: input.ipAddress } : {},
          timestamp: Date.now()
        });
        return {
          stopped: true,
          clearCookie,
          impersonatedBy: claims.impersonatedBy,
          targetUserId: record.userId,
          ...claims.impersonatorSessionId !== void 0 ? { impersonatorSessionId: claims.impersonatorSessionId } : {}
        };
      },
      async inspectImpersonation(sessionToken) {
        const { ctx: currentCtx, db } = requireRuntime();
        const verifier = currentCtx.config.session.hashVerifier ? (0, import_sea_auth.hashTokenVerifier)(sessionToken.trim()) : sessionToken.trim();
        const session = await db.sessions.findByTokenHash(verifier);
        if (!session || session.revokedAt !== null || session.absoluteExpiresAt.getTime() <= Date.now()) {
          return null;
        }
        return readImpersonationClaims(session);
      }
    };
    extensionRef = ext;
    return ext;
  }
  const routes = enableRoutes ? [
    {
      method: "POST",
      path: "/admin/users/ban",
      requireAuth: true,
      description: "Ban/suspend a lower-ranked user and immediately revoke all active sessions",
      handler: async (reqCtx, pluginCtx) => {
        const actor = await resolveSessionFromHeaders(reqCtx.headers, pluginCtx);
        if (!actor) throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_SESSION_NOT_FOUND");
        const body = await reqCtx.request.json().catch(() => ({}));
        const targetUserId = typeof body["targetUserId"] === "string" ? body["targetUserId"] : "";
        const reason = typeof body["reason"] === "string" ? body["reason"] : "";
        const expiresInSeconds = typeof body["expiresInSeconds"] === "number" ? body["expiresInSeconds"] : void 0;
        const summary = await extensionRef.banUser({
          actorId: actor.user.id,
          actorSessionId: actor.session.id,
          targetUserId,
          reason,
          ...expiresInSeconds !== void 0 ? { expiresInSeconds } : {},
          ...reqCtx.ipAddress !== void 0 ? { ipAddress: reqCtx.ipAddress } : {}
        });
        return jsonResponse(summary, 200);
      }
    },
    {
      method: "POST",
      path: "/admin/users/unban",
      requireAuth: true,
      description: "Lift a suspension from a user account",
      handler: async (reqCtx, pluginCtx) => {
        const actor = await resolveSessionFromHeaders(reqCtx.headers, pluginCtx);
        if (!actor) throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_SESSION_NOT_FOUND");
        const body = await reqCtx.request.json().catch(() => ({}));
        const targetUserId = typeof body["targetUserId"] === "string" ? body["targetUserId"] : "";
        const summary = await extensionRef.unbanUser({
          actorId: actor.user.id,
          actorSessionId: actor.session.id,
          targetUserId,
          ...reqCtx.ipAddress !== void 0 ? { ipAddress: reqCtx.ipAddress } : {}
        });
        return jsonResponse(summary, 200);
      }
    },
    {
      method: "POST",
      path: "/admin/users/set-role",
      requireAuth: true,
      description: "Assign a role to a lower-ranked user with privilege-escalation locks",
      handler: async (reqCtx, pluginCtx) => {
        const actor = await resolveSessionFromHeaders(reqCtx.headers, pluginCtx);
        if (!actor) throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_SESSION_NOT_FOUND");
        const body = await reqCtx.request.json().catch(() => ({}));
        const targetUserId = typeof body["targetUserId"] === "string" ? body["targetUserId"] : "";
        const role = typeof body["role"] === "string" ? body["role"] : "";
        const summary = await extensionRef.setUserRole({
          actorId: actor.user.id,
          actorSessionId: actor.session.id,
          targetUserId,
          role,
          ...reqCtx.ipAddress !== void 0 ? { ipAddress: reqCtx.ipAddress } : {}
        });
        return jsonResponse(summary, 200);
      }
    },
    {
      method: "POST",
      path: "/admin/impersonate",
      requireAuth: true,
      description: "Start a time-bounded, audited impersonation session for a lower-ranked user",
      handler: async (reqCtx, pluginCtx) => {
        const actor = await resolveSessionFromHeaders(reqCtx.headers, pluginCtx);
        if (!actor) throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_SESSION_NOT_FOUND");
        const body = await reqCtx.request.json().catch(() => ({}));
        const targetUserId = typeof body["targetUserId"] === "string" ? body["targetUserId"] : "";
        const reason = typeof body["reason"] === "string" ? body["reason"] : "";
        const durationSeconds = typeof body["durationSeconds"] === "number" ? body["durationSeconds"] : void 0;
        const result = await extensionRef.startImpersonation({
          actorId: actor.user.id,
          actorSessionId: actor.session.id,
          targetUserId,
          reason,
          ...durationSeconds !== void 0 ? { durationSeconds } : {},
          ...reqCtx.ipAddress !== void 0 ? { ipAddress: reqCtx.ipAddress } : {},
          ...reqCtx.userAgent !== void 0 ? { userAgent: reqCtx.userAgent } : {}
        });
        return jsonResponse(
          {
            targetUser: result.targetUser,
            session: result.session,
            claims: result.claims
          },
          200,
          { "set-cookie": result.setCookie }
        );
      }
    },
    {
      method: "POST",
      path: "/admin/impersonate/stop",
      requireAuth: true,
      description: "Terminate the active impersonation session and emit audit event",
      handler: async (reqCtx, pluginCtx) => {
        const actor = await resolveSessionFromHeaders(reqCtx.headers, pluginCtx);
        if (!actor) throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_SESSION_NOT_FOUND");
        const stopped = await extensionRef.stopImpersonation({
          sessionId: actor.session.id,
          ...reqCtx.ipAddress !== void 0 ? { ipAddress: reqCtx.ipAddress } : {}
        });
        return jsonResponse(stopped, 200, { "set-cookie": stopped.clearCookie });
      }
    },
    {
      method: "GET",
      path: "/admin/impersonate/status",
      requireAuth: true,
      description: "Inspect impersonation claims on the current session",
      handler: async (reqCtx, pluginCtx) => {
        const actor = await resolveSessionFromHeaders(reqCtx.headers, pluginCtx);
        if (!actor) throw new import_sea_auth.SeaAuthAuthenticationError("AUTH_SESSION_NOT_FOUND");
        const claims = readImpersonationClaims(actor.session);
        return jsonResponse({ impersonating: claims !== null, claims }, 200);
      }
    }
  ] : [];
  let unsubSessionCreated;
  return (0, import_sea_auth.definePlugin)({
    id: "admin",
    version: "0.1.0",
    coreVersion: "^0.1.0",
    options,
    routes,
    extend: createExtension,
    hooks: {
      onInit(ctx) {
        unsubSessionCreated = ctx.events.on("session:created", async (payload) => {
          const db = ctx.config.database;
          if (!(0, import_sea_auth.isCoreDatabaseAdapter)(db)) return;
          const user = await db.users.findById(payload.userId);
          if (user && readBanFromUser(user).banned) {
            await db.sessions.delete(payload.sessionId);
          }
        });
      },
      async onRequest(reqCtx, pluginCtx) {
        const resolved = await resolveSessionFromHeaders(reqCtx.headers, pluginCtx);
        if (resolved && readBanFromUser(resolved.user).banned) {
          const db = pluginCtx.config.database;
          if ((0, import_sea_auth.isCoreDatabaseAdapter)(db)) {
            await db.sessions.deleteByUserId(resolved.user.id);
          }
          return jsonResponse(
            {
              error: {
                code: "AUTHZ_FORBIDDEN",
                message: "Your account has been suspended by an administrator."
              }
            },
            403
          );
        }
        return void 0;
      },
      onDestroy() {
        unsubSessionCreated?.();
        unsubSessionCreated = void 0;
      }
    }
  });
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  adminPlugin
});
//# sourceMappingURL=index.cjs.map
