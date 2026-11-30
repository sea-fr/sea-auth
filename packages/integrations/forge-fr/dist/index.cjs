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
  ForgeAuthError: () => ForgeAuthError,
  ForgeAuthIdentityKey: () => ForgeAuthIdentityKey,
  ForgeForbiddenError: () => ForgeForbiddenError,
  ForgeUnauthorizedError: () => ForgeUnauthorizedError,
  SeaAuthContextKey: () => SeaAuthContextKey,
  SeaAuthForgeTokens: () => SeaAuthForgeTokens,
  SeaAuthSessionKey: () => SeaAuthSessionKey,
  SeaAuthUserKey: () => SeaAuthUserKey,
  buildForgeAuthIdentity: () => buildForgeAuthIdentity,
  createForgeAuthHandler: () => createForgeAuthHandler,
  createForgeAuthMiddleware: () => createForgeAuthMiddleware,
  createForgeAuthPlugin: () => createForgeAuthPlugin,
  createForgeContextKey: () => createForgeContextKey,
  createForgeSeaAuthStrategy: () => createForgeSeaAuthStrategy,
  createForgeToken: () => createForgeToken,
  forgeAuth: () => forgeAuth,
  getForgeIdentity: () => getForgeIdentity,
  getSeaAuth: () => getSeaAuth,
  getSeaSession: () => getSeaSession,
  getSeaUser: () => getSeaUser,
  mountForgeAuth: () => mountForgeAuth,
  requireForgeAuth: () => requireForgeAuth,
  requireForgeGuest: () => requireForgeGuest,
  requireForgePermission: () => requireForgePermission,
  requireForgePermissions: () => requireForgePermissions,
  requireForgeRole: () => requireForgeRole,
  requireForgeRoles: () => requireForgeRoles,
  requireSeaAuth: () => requireSeaAuth,
  resolveForgeRequestAuth: () => resolveForgeRequestAuth,
  setSeaAuthContext: () => setSeaAuthContext
});
module.exports = __toCommonJS(index_exports);
var import_http = require("@sea-auth/http");
var import_sea_auth = require("sea-auth");
function createForgeContextKey(description) {
  return Object.freeze({
    id: /* @__PURE__ */ Symbol(`forge.context.${description}`),
    description,
    hasDefault: false
  });
}
function createForgeToken(description) {
  return Object.freeze({
    id: /* @__PURE__ */ Symbol(`forge.token.${description}`),
    description
  });
}
var ForgeAuthError = class extends Error {
  code;
  statusCode;
  expose;
  details;
  timestamp;
  constructor(message, options = {}) {
    super(message, options.cause !== void 0 ? { cause: options.cause } : void 0);
    this.name = new.target.name;
    this.statusCode = options.statusCode ?? 401;
    this.code = options.code ?? "UNAUTHORIZED";
    this.expose = options.expose ?? this.statusCode < 500;
    if (options.details !== void 0) {
      this.details = options.details;
    }
    this.timestamp = (/* @__PURE__ */ new Date()).toISOString();
    Object.setPrototypeOf(this, new.target.prototype);
  }
  toPublicJSON(options) {
    return {
      error: {
        code: this.code,
        message: this.expose ? this.message : "Internal Server Error",
        ...options?.requestId !== void 0 ? { requestId: options.requestId } : {},
        ...this.expose && this.details !== void 0 ? { details: this.details } : {}
      }
    };
  }
};
var ForgeUnauthorizedError = class extends ForgeAuthError {
  constructor(message = "Authentication is required.", options = {}) {
    super(message, {
      ...options,
      code: options.code ?? "AUTH_UNAUTHORIZED",
      statusCode: 401,
      expose: options.expose ?? true
    });
  }
};
var ForgeForbiddenError = class extends ForgeAuthError {
  constructor(message = "Access denied.", options = {}) {
    super(message, {
      ...options,
      code: options.code ?? "AUTHZ_FORBIDDEN",
      statusCode: 403,
      expose: options.expose ?? true
    });
  }
};
var SeaAuthContextKey = createForgeContextKey("sea-auth.locals");
var SeaAuthUserKey = createForgeContextKey("sea-auth.user");
var SeaAuthSessionKey = createForgeContextKey("sea-auth.session");
var ForgeAuthIdentityKey = createForgeContextKey("auth.identity");
var SeaAuthForgeTokens = Object.freeze({
  auth: createForgeToken("SeaAuthEngine")
});
var CONTEXT_LOCALS_MAP = /* @__PURE__ */ new WeakMap();
var CONTEXT_IDENTITY_MAP = /* @__PURE__ */ new WeakMap();
var REQUEST_RESOLUTION_CACHE = /* @__PURE__ */ new WeakMap();
function extractStringArray(value) {
  if (typeof value === "string" && value.trim().length > 0) {
    return [value.trim()];
  }
  if (Array.isArray(value)) {
    return value.filter((item) => typeof item === "string" && item.length > 0);
  }
  return [];
}
function buildForgeAuthIdentity(user, session) {
  const userMeta = user.metadata ?? {};
  const sessionMeta = session.metadata ?? {};
  const roles = extractStringArray(
    userMeta["roles"] ?? userMeta["role"] ?? sessionMeta["roles"] ?? sessionMeta["role"]
  );
  const permissions = extractStringArray(
    userMeta["permissions"] ?? sessionMeta["permissions"]
  );
  const scopes = extractStringArray(userMeta["scopes"] ?? sessionMeta["scopes"]);
  const rawTenant = sessionMeta["organizationId"] ?? sessionMeta["tenantId"] ?? userMeta["organizationId"] ?? userMeta["tenantId"];
  const tenantId = typeof rawTenant === "string" && rawTenant.length > 0 ? rawTenant : void 0;
  return Object.freeze({
    subject: user.id,
    method: "sea_auth",
    sessionId: session.id,
    ...tenantId !== void 0 ? { tenantId } : {},
    roles: Object.freeze([...roles]),
    permissions: Object.freeze([...permissions]),
    scopes: Object.freeze([...scopes]),
    claims: Object.freeze({
      user,
      session
    })
  });
}
function setSeaAuthContext(ctx, locals, identityKey = ForgeAuthIdentityKey) {
  CONTEXT_LOCALS_MAP.set(ctx, locals);
  if (locals.identity) {
    CONTEXT_IDENTITY_MAP.set(ctx, locals.identity);
  }
  if (typeof ctx.set === "function") {
    ctx.set(SeaAuthContextKey, locals);
    ctx.set(SeaAuthUserKey, locals.user);
    ctx.set(SeaAuthSessionKey, locals.session);
    if (locals.identity) {
      ctx.set(identityKey, locals.identity);
    }
  } else if (typeof ctx.setState === "function") {
    ctx.setState("sea-auth.locals", locals);
    ctx.setState("sea-auth.user", locals.user);
    ctx.setState("sea-auth.session", locals.session);
    if (locals.identity) {
      ctx.setState("auth.identity", locals.identity);
    }
  }
}
function getSeaAuth(ctx) {
  if (typeof ctx.get === "function") {
    const fromKey = ctx.get(SeaAuthContextKey);
    if (fromKey !== void 0) {
      return fromKey;
    }
  }
  if (typeof ctx.getState === "function") {
    const fromState = ctx.getState("sea-auth.locals");
    if (fromState !== void 0) {
      return fromState;
    }
  }
  return CONTEXT_LOCALS_MAP.get(ctx);
}
function getSeaUser(ctx) {
  return getSeaAuth(ctx)?.user ?? null;
}
function getSeaSession(ctx) {
  return getSeaAuth(ctx)?.session ?? null;
}
function getForgeIdentity(ctx, identityKey = ForgeAuthIdentityKey) {
  if (typeof ctx.get === "function") {
    const typed = ctx.get(identityKey);
    if (typed !== void 0) {
      return typed;
    }
  }
  return getSeaAuth(ctx)?.identity ?? CONTEXT_IDENTITY_MAP.get(ctx);
}
function requireSeaAuth(ctx) {
  const locals = getSeaAuth(ctx);
  if (!locals || !locals.user || !locals.session || !locals.identity) {
    throw new ForgeUnauthorizedError("Authentication is required.");
  }
  return {
    auth: locals.auth,
    user: locals.user,
    session: locals.session,
    identity: locals.identity
  };
}
async function resolveForgeRequestAuth(auth, ctx, options) {
  let pending = REQUEST_RESOLUTION_CACHE.get(ctx.request);
  if (!pending) {
    const headers = ctx.headers ?? ctx.request.headers;
    pending = (0, import_http.resolveRequestAuth)(auth, headers, {
      ...ctx.remoteAddress !== void 0 ? { ipAddress: ctx.remoteAddress } : {},
      ...options?.trustProxy !== void 0 ? { trustProxy: options.trustProxy } : {}
    });
    REQUEST_RESOLUTION_CACHE.set(ctx.request, pending);
  }
  const resolved = await pending;
  const user = resolved.user ?? null;
  const session = resolved.session ?? null;
  const identity = user && session ? options?.mapIdentity ? options.mapIdentity(user, session) : buildForgeAuthIdentity(user, session) : null;
  const locals = {
    auth,
    user,
    session,
    identity
  };
  setSeaAuthContext(ctx, locals, options?.identityKey ?? ForgeAuthIdentityKey);
  return { locals, resolved };
}
function createForgeAuthHandler(auth, options = {}) {
  const handler = (0, import_http.createAuthHandler)(auth, options);
  return async function seaAuthForgeRouteHandler(ctx) {
    return handler(ctx.request, {
      ...ctx.remoteAddress !== void 0 ? { ipAddress: ctx.remoteAddress } : {}
    });
  };
}
function createForgeAuthMiddleware(auth, options = {}) {
  return async function seaAuthForgeMiddleware(ctx, next) {
    const { resolved } = await resolveForgeRequestAuth(auth, ctx, options);
    if (resolved.setCookie && typeof ctx.appendHeader === "function") {
      ctx.appendHeader("set-cookie", resolved.setCookie);
    }
    const response = await next();
    if (resolved.setCookie && response instanceof Response) {
      const existing = response.headers.get("set-cookie");
      if (!existing || !existing.includes(resolved.setCookie)) {
        return (0, import_http.appendSetCookieToResponse)(response, resolved.setCookie);
      }
    }
    return response;
  };
}
function createForgeSeaAuthStrategy(auth, options = {}) {
  return {
    name: options.name ?? "sea_auth",
    async authenticate(ctx) {
      const { locals, resolved } = await resolveForgeRequestAuth(
        auth,
        ctx,
        options
      );
      if (resolved.setCookie && typeof ctx.appendHeader === "function") {
        ctx.appendHeader("set-cookie", resolved.setCookie);
      }
      return locals.identity;
    }
  };
}
function mountForgeAuth(app, auth, options = {}) {
  const rawBase = options.basePath ?? auth.config.basePath;
  const normalized = rawBase.startsWith("/") ? rawBase.replace(/\/+$/, "") : `/${rawBase.replace(/\/+$/, "")}`;
  if (normalized.length === 0 || normalized === "/") {
    throw new ForgeAuthError(
      'Sea Auth basePath in ForgeJS must be a non-root prefix such as "/api/auth".',
      { code: "CONFIGURATION_ERROR", statusCode: 500, expose: false }
    );
  }
  const handler = createForgeAuthHandler(auth, options);
  const middleware = createForgeAuthMiddleware(auth, options);
  const strategy = createForgeSeaAuthStrategy(auth, options);
  if (options.registerMiddleware !== false) {
    app.use(middleware, options.middlewareOptions ?? { tier: "global", name: "sea-auth" });
  }
  app.all(`${normalized}/*path`, handler);
  app.all(normalized, handler);
  if (typeof app.registerProvider === "function") {
    app.registerProvider(
      { token: SeaAuthForgeTokens.auth, useValue: auth },
      { export: true }
    );
  }
  return {
    basePath: normalized,
    handler,
    middleware,
    strategy
  };
}
var forgeAuth = mountForgeAuth;
function createForgeAuthPlugin(auth, options = {}) {
  return Object.freeze({
    name: options.name ?? "@sea-auth/forge-fr",
    version: options.version ?? "0.1.0",
    forgeVersion: options.forgeVersion ?? "^0.1.0 || ^1.0.0-rc.1 || ^1.0.0",
    capabilities: ["di:register", "lifecycle:hook"],
    register(ctx) {
      ctx.registerProvider(
        { token: SeaAuthForgeTokens.auth, useValue: auth },
        { export: true }
      );
    },
    async onReady() {
      await auth.init();
    },
    async onShutdown() {
      await auth.destroy();
    }
  });
}
function buildJsonErrorResponse(status, code, message) {
  return new Response(
    JSON.stringify({
      error: {
        code,
        message
      }
    }),
    {
      status,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "no-store, no-cache, must-revalidate",
        "x-content-type-options": "nosniff"
      }
    }
  );
}
function buildRedirectResponse(ctx, location) {
  if (typeof ctx.redirect === "function") {
    const res = ctx.redirect(location, 302);
    res.headers.set("cache-control", "no-store");
    return res;
  }
  return new Response(null, {
    status: 302,
    headers: {
      location,
      "cache-control": "no-store"
    }
  });
}
function requireForgeAuth(options = {}) {
  return async function seaAuthRequireForgeAuth(ctx, next) {
    let locals = getSeaAuth(ctx);
    if (!locals && options.auth) {
      const resolved = await resolveForgeRequestAuth(options.auth, ctx);
      locals = resolved.locals;
    }
    if (locals?.session && locals.user) {
      return next();
    }
    if (options.onUnauthorized) {
      return options.onUnauthorized(ctx);
    }
    if (options.redirectTo !== void 0) {
      const trustedOrigins = locals?.auth.config.trustedOrigins ?? options.auth?.config.trustedOrigins ?? [];
      const safeLocation = (0, import_sea_auth.validateRedirectUrl)(options.redirectTo, trustedOrigins);
      return buildRedirectResponse(ctx, safeLocation);
    }
    if (options.throwError) {
      throw new ForgeUnauthorizedError("Authentication is required.");
    }
    return buildJsonErrorResponse(401, "AUTH_UNAUTHORIZED", "Authentication is required.");
  };
}
function requireForgeGuest(options = {}) {
  return async function seaAuthRequireForgeGuest(ctx, next) {
    let locals = getSeaAuth(ctx);
    if (!locals && options.auth) {
      const resolved = await resolveForgeRequestAuth(options.auth, ctx);
      locals = resolved.locals;
    }
    if (!locals?.session || !locals.user) {
      return next();
    }
    if (options.onAuthenticated) {
      return options.onAuthenticated(ctx);
    }
    if (options.redirectTo !== void 0) {
      const trustedOrigins = locals.auth.config.trustedOrigins ?? options.auth?.config.trustedOrigins ?? [];
      const safeLocation = (0, import_sea_auth.validateRedirectUrl)(options.redirectTo, trustedOrigins);
      return buildRedirectResponse(ctx, safeLocation);
    }
    if (options.throwError) {
      throw new ForgeForbiddenError("Guest access only.");
    }
    return buildJsonErrorResponse(403, "AUTHZ_GUEST_ONLY", "Guest access only.");
  };
}
function requireForgeRoles(roles, options = {}) {
  const required = typeof roles === "string" ? [roles] : [...roles];
  const mode = options.mode ?? "any";
  return async function seaAuthRequireForgeRoles(ctx, next) {
    let locals = getSeaAuth(ctx);
    if (!locals && options.auth) {
      const resolved = await resolveForgeRequestAuth(options.auth, ctx);
      locals = resolved.locals;
    }
    if (!locals?.session || !locals.user || !locals.identity) {
      if (options.onUnauthorized) return options.onUnauthorized(ctx);
      if (options.throwError) throw new ForgeUnauthorizedError("Authentication is required.");
      return buildJsonErrorResponse(401, "AUTH_UNAUTHORIZED", "Authentication is required.");
    }
    const userRoles = locals.identity.roles;
    const allowed = mode === "all" ? required.every((role) => userRoles.includes(role)) : required.some((role) => userRoles.includes(role));
    if (allowed) {
      return next();
    }
    const missing = required.filter((role) => !userRoles.includes(role));
    if (options.onForbidden) {
      return options.onForbidden(ctx, missing);
    }
    if (options.throwError) {
      throw new ForgeForbiddenError(`Missing required role: ${required.join(", ")}.`);
    }
    return buildJsonErrorResponse(
      403,
      "AUTHZ_FORBIDDEN",
      `Missing required role: ${required.join(", ")}.`
    );
  };
}
function defaultPermissionMatch(identity, permission) {
  if (identity.roles.includes("admin") || identity.permissions.includes("*")) {
    return true;
  }
  if (identity.permissions.includes(permission)) {
    return true;
  }
  const [resource] = permission.split(":");
  if (resource && identity.permissions.includes(`${resource}:*`)) {
    return true;
  }
  return false;
}
function requireForgePermissions(permissions, options = {}) {
  const required = typeof permissions === "string" ? [permissions] : [...permissions];
  const mode = options.mode ?? "all";
  return async function seaAuthRequireForgePermissions(ctx, next) {
    let locals = getSeaAuth(ctx);
    if (!locals && options.auth) {
      const resolved = await resolveForgeRequestAuth(options.auth, ctx);
      locals = resolved.locals;
    }
    if (!locals?.session || !locals.user || !locals.identity) {
      if (options.onUnauthorized) return options.onUnauthorized(ctx);
      if (options.throwError) throw new ForgeUnauthorizedError("Authentication is required.");
      return buildJsonErrorResponse(401, "AUTH_UNAUTHORIZED", "Authentication is required.");
    }
    const { user, session, identity } = locals;
    const missing = [];
    for (const perm of required) {
      const granted = options.check ? await options.check(user, session, perm, ctx) : defaultPermissionMatch(identity, perm);
      if (!granted) {
        missing.push(perm);
      }
    }
    const allowed = mode === "any" ? missing.length < required.length : missing.length === 0;
    if (allowed) {
      return next();
    }
    if (options.onForbidden) {
      return options.onForbidden(ctx, missing);
    }
    if (options.throwError) {
      throw new ForgeForbiddenError(`Missing required permission: ${missing.join(", ")}.`);
    }
    return buildJsonErrorResponse(
      403,
      "AUTHZ_FORBIDDEN",
      `Missing required permission: ${missing.join(", ")}.`
    );
  };
}
var requireForgeRole = requireForgeRoles;
var requireForgePermission = requireForgePermissions;
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  ForgeAuthError,
  ForgeAuthIdentityKey,
  ForgeForbiddenError,
  ForgeUnauthorizedError,
  SeaAuthContextKey,
  SeaAuthForgeTokens,
  SeaAuthSessionKey,
  SeaAuthUserKey,
  buildForgeAuthIdentity,
  createForgeAuthHandler,
  createForgeAuthMiddleware,
  createForgeAuthPlugin,
  createForgeContextKey,
  createForgeSeaAuthStrategy,
  createForgeToken,
  forgeAuth,
  getForgeIdentity,
  getSeaAuth,
  getSeaSession,
  getSeaUser,
  mountForgeAuth,
  requireForgeAuth,
  requireForgeGuest,
  requireForgePermission,
  requireForgePermissions,
  requireForgeRole,
  requireForgeRoles,
  requireSeaAuth,
  resolveForgeRequestAuth,
  setSeaAuthContext
});
//# sourceMappingURL=index.cjs.map
