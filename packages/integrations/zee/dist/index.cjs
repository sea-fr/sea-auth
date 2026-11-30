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
  ZeeAuthError: () => ZeeAuthError,
  ZeeForbiddenError: () => ZeeForbiddenError,
  ZeeUnauthorizedError: () => ZeeUnauthorizedError,
  createZeeAuthDerive: () => createZeeAuthDerive,
  createZeeAuthHandler: () => createZeeAuthHandler,
  createZeeAuthPlugin: () => createZeeAuthPlugin,
  enrichZeeUser: () => enrichZeeUser,
  getZeeAuth: () => getZeeAuth,
  getZeeSession: () => getZeeSession,
  getZeeUser: () => getZeeUser,
  requireZeeAuth: () => requireZeeAuth,
  requireZeeGuest: () => requireZeeGuest,
  requireZeePermission: () => requireZeePermission,
  requireZeePermissions: () => requireZeePermissions,
  requireZeeRole: () => requireZeeRole,
  requireZeeRoles: () => requireZeeRoles,
  resolveZeeAuth: () => resolveZeeAuth,
  zeeAuth: () => zeeAuth,
  zeeSeaAuth: () => zeeSeaAuth
});
module.exports = __toCommonJS(index_exports);
var import_http = require("@sea-auth/http");
var import_sea_auth = require("sea-auth");
var ZeeAuthError = class extends Error {
  status;
  code;
  expose;
  details;
  headers;
  constructor(message, options = {}) {
    super(message, options.cause !== void 0 ? { cause: options.cause } : void 0);
    this.name = new.target.name;
    this.status = options.status ?? 401;
    this.code = options.code ?? "UNAUTHORIZED";
    this.expose = options.expose ?? this.status < 500;
    this.details = options.details;
    this.headers = options.headers;
    Object.setPrototypeOf(this, new.target.prototype);
  }
};
var ZeeUnauthorizedError = class extends ZeeAuthError {
  constructor(message = "Authentication is required.", options = {}) {
    super(message, {
      ...options,
      status: 401,
      code: options.code ?? "AUTH_UNAUTHORIZED",
      expose: options.expose ?? true
    });
  }
};
var ZeeForbiddenError = class extends ZeeAuthError {
  constructor(message = "Access denied.", options = {}) {
    super(message, {
      ...options,
      status: 403,
      code: options.code ?? "AUTHZ_FORBIDDEN",
      expose: options.expose ?? true
    });
  }
};
var REQUEST_RESOLUTION_CACHE = /* @__PURE__ */ new WeakMap();
var REQUEST_SET_COOKIE_CACHE = /* @__PURE__ */ new WeakMap();
var REQUEST_LOCALS_CACHE = /* @__PURE__ */ new WeakMap();
function extractStringArray(value) {
  if (typeof value === "string" && value.trim().length > 0) {
    return [value.trim()];
  }
  if (Array.isArray(value)) {
    return value.filter((item) => typeof item === "string" && item.length > 0);
  }
  return [];
}
function enrichZeeUser(user, session) {
  const userMeta = user.metadata ?? {};
  const sessionMeta = session?.metadata ?? {};
  const roles = extractStringArray(
    userMeta["roles"] ?? userMeta["role"] ?? sessionMeta["roles"] ?? sessionMeta["role"]
  );
  const permissions = extractStringArray(
    userMeta["permissions"] ?? sessionMeta["permissions"]
  );
  return Object.freeze({
    ...user,
    roles: Object.freeze([...roles]),
    permissions: Object.freeze([...permissions])
  });
}
async function resolveZeeAuth(ctx, auth, options) {
  let pending = REQUEST_RESOLUTION_CACHE.get(ctx.request);
  if (!pending) {
    pending = (0, import_http.resolveRequestAuth)(auth, ctx.request.headers, {
      ...options?.trustProxy !== void 0 ? { trustProxy: options.trustProxy } : {}
    });
    REQUEST_RESOLUTION_CACHE.set(ctx.request, pending);
  }
  const resolved = await pending;
  const session = resolved.session ?? null;
  const rawUser = resolved.user ?? null;
  const user = rawUser ? enrichZeeUser(rawUser, session) : null;
  if (resolved.setCookie) {
    REQUEST_SET_COOKIE_CACHE.set(ctx.request, resolved.setCookie);
    if (ctx.set && !ctx.set.headers["set-cookie"]) {
      ctx.set.headers["set-cookie"] = resolved.setCookie;
    }
  }
  const locals = {
    auth,
    user,
    session
  };
  REQUEST_LOCALS_CACHE.set(ctx.request, locals);
  return { locals, resolved };
}
function getZeeAuth(ctx) {
  if (ctx.seaAuth) {
    return ctx.seaAuth;
  }
  return REQUEST_LOCALS_CACHE.get(ctx.request);
}
function getZeeUser(ctx) {
  return ctx.user ?? getZeeAuth(ctx)?.user ?? null;
}
function getZeeSession(ctx) {
  return ctx.session ?? getZeeAuth(ctx)?.session ?? null;
}
function createZeeAuthHandler(auth, options = {}) {
  const handler = (0, import_http.createAuthHandler)(auth, options);
  return async function seaAuthZeeHandler({ request }) {
    return handler(request);
  };
}
function createZeeAuthDerive(auth, options) {
  return async function seaAuthZeeDerive(ctx) {
    const { locals } = await resolveZeeAuth(ctx, auth, options);
    return {
      seaAuth: locals,
      user: locals.user,
      session: locals.session
    };
  };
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
function requireZeeAuth(options = {}) {
  return async function seaAuthRequireZeeAuth(ctx) {
    let locals = getZeeAuth(ctx);
    if (!locals && options.auth) {
      const resolved = await resolveZeeAuth(ctx, options.auth);
      locals = resolved.locals;
    }
    const user = ctx.user ?? locals?.user ?? null;
    const session = ctx.session ?? locals?.session ?? null;
    if (user && session) {
      return void 0;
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
      throw new ZeeUnauthorizedError("Authentication is required.");
    }
    return buildJsonErrorResponse(401, "AUTH_UNAUTHORIZED", "Authentication is required.");
  };
}
function requireZeeGuest(options = {}) {
  return async function seaAuthRequireZeeGuest(ctx) {
    let locals = getZeeAuth(ctx);
    if (!locals && options.auth) {
      const resolved = await resolveZeeAuth(ctx, options.auth);
      locals = resolved.locals;
    }
    const user = ctx.user ?? locals?.user ?? null;
    const session = ctx.session ?? locals?.session ?? null;
    if (!user || !session) {
      return void 0;
    }
    if (options.onAuthenticated) {
      return options.onAuthenticated(ctx);
    }
    if (options.redirectTo !== void 0) {
      const trustedOrigins = locals?.auth.config.trustedOrigins ?? options.auth?.config.trustedOrigins ?? [];
      const safeLocation = (0, import_sea_auth.validateRedirectUrl)(options.redirectTo, trustedOrigins);
      return buildRedirectResponse(ctx, safeLocation);
    }
    if (options.throwError) {
      throw new ZeeForbiddenError("Guest access only.");
    }
    return buildJsonErrorResponse(403, "AUTHZ_GUEST_ONLY", "Guest access only.");
  };
}
function requireZeeRoles(roles, options = {}) {
  const required = typeof roles === "string" ? [roles] : [...roles];
  const mode = options.mode ?? "any";
  return async function seaAuthRequireZeeRoles(ctx) {
    let locals = getZeeAuth(ctx);
    if (!locals && options.auth) {
      const resolved = await resolveZeeAuth(ctx, options.auth);
      locals = resolved.locals;
    }
    const user = ctx.user ?? locals?.user ?? null;
    const session = ctx.session ?? locals?.session ?? null;
    if (!user || !session) {
      if (options.onUnauthorized) return options.onUnauthorized(ctx);
      if (options.throwError) throw new ZeeUnauthorizedError("Authentication is required.");
      return buildJsonErrorResponse(401, "AUTH_UNAUTHORIZED", "Authentication is required.");
    }
    const userRoles = user.roles;
    const allowed = mode === "all" ? required.every((r) => userRoles.includes(r)) : required.some((r) => userRoles.includes(r));
    if (allowed) {
      return void 0;
    }
    const missing = required.filter((r) => !userRoles.includes(r));
    if (options.onForbidden) {
      return options.onForbidden(ctx, missing);
    }
    if (options.throwError) {
      throw new ZeeForbiddenError(`Missing required role: ${required.join(", ")}.`);
    }
    return buildJsonErrorResponse(
      403,
      "AUTHZ_FORBIDDEN",
      `Missing required role: ${required.join(", ")}.`
    );
  };
}
function defaultZeePermissionMatch(user, permission) {
  if (user.roles.includes("admin") || user.permissions.includes("*")) {
    return true;
  }
  if (user.permissions.includes(permission)) {
    return true;
  }
  const [resource] = permission.split(":");
  if (resource && user.permissions.includes(`${resource}:*`)) {
    return true;
  }
  return false;
}
function requireZeePermissions(permissions, options = {}) {
  const required = typeof permissions === "string" ? [permissions] : [...permissions];
  const mode = options.mode ?? "all";
  return async function seaAuthRequireZeePermissions(ctx) {
    let locals = getZeeAuth(ctx);
    if (!locals && options.auth) {
      const resolved = await resolveZeeAuth(ctx, options.auth);
      locals = resolved.locals;
    }
    const user = ctx.user ?? locals?.user ?? null;
    const session = ctx.session ?? locals?.session ?? null;
    if (!user || !session) {
      if (options.onUnauthorized) return options.onUnauthorized(ctx);
      if (options.throwError) throw new ZeeUnauthorizedError("Authentication is required.");
      return buildJsonErrorResponse(401, "AUTH_UNAUTHORIZED", "Authentication is required.");
    }
    const missing = [];
    for (const perm of required) {
      const granted = options.check ? await options.check(user, session, perm, ctx) : defaultZeePermissionMatch(user, perm);
      if (!granted) {
        missing.push(perm);
      }
    }
    const allowed = mode === "any" ? missing.length < required.length : missing.length === 0;
    if (allowed) {
      return void 0;
    }
    if (options.onForbidden) {
      return options.onForbidden(ctx, missing);
    }
    if (options.throwError) {
      throw new ZeeForbiddenError(`Missing required permission: ${missing.join(", ")}.`);
    }
    return buildJsonErrorResponse(
      403,
      "AUTHZ_FORBIDDEN",
      `Missing required permission: ${missing.join(", ")}.`
    );
  };
}
var requireZeeRole = requireZeeRoles;
var requireZeePermission = requireZeePermissions;
function createZeeAuthPlugin(auth, options = {}) {
  const rawBase = options.basePath ?? auth.config.basePath;
  const basePath = rawBase.startsWith("/") ? rawBase.replace(/\/+$/, "") || "/api/auth" : `/${rawBase.replace(/\/+$/, "")}`;
  const scope = options.scope ?? "global";
  const handler = createZeeAuthHandler(auth, options);
  const derive = createZeeAuthDerive(
    auth,
    options.trustProxy !== void 0 ? { trustProxy: options.trustProxy } : void 0
  );
  const setup = (app) => {
    app.decorate?.("seaAuthEngine", auth);
    app.all(basePath, handler);
    app.all(`${basePath}/*`, handler);
    app.derive?.(derive, { scope });
    app.onMapResponse?.(
      (ctx) => {
        const refreshedCookie = REQUEST_SET_COOKIE_CACHE.get(ctx.request);
        if (refreshedCookie && ctx.response instanceof Response) {
          const existing = ctx.response.headers.get("set-cookie");
          if (!existing || !existing.includes(refreshedCookie)) {
            return (0, import_http.appendSetCookieToResponse)(ctx.response, refreshedCookie);
          }
        }
        return void 0;
      },
      { scope }
    );
    app.macro?.({
      requireAuth(enabled) {
        if (!enabled) return {};
        const guardOpts = typeof enabled === "object" ? { auth, ...enabled } : { auth };
        return {
          beforeHandle: requireZeeAuth(guardOpts)
        };
      },
      requireGuest(enabled) {
        if (!enabled) return {};
        const guardOpts = typeof enabled === "object" ? { auth, ...enabled } : { auth };
        return {
          beforeHandle: requireZeeGuest(guardOpts)
        };
      },
      roles(required) {
        return {
          order: 10,
          beforeHandle: requireZeeRoles(required, { auth })
        };
      },
      permissions(required) {
        return {
          order: 10,
          beforeHandle: requireZeePermissions(required, { auth })
        };
      }
    });
    app.onStart?.(async () => {
      await auth.init();
    });
    app.onStop?.(async () => {
      await auth.destroy();
    });
    return app;
  };
  return Object.freeze({
    "~zeePlugin": true,
    name: "@sea-auth/zee",
    seed: options.seed ?? { basePath, scope },
    basePath,
    handler,
    derive,
    requireAuth: requireZeeAuth,
    requireGuest: requireZeeGuest,
    requireRoles: requireZeeRoles,
    requirePermissions: requireZeePermissions,
    setup,
    async onStart() {
      await auth.init();
    },
    async onStop() {
      await auth.destroy();
    }
  });
}
var zeeSeaAuth = createZeeAuthPlugin;
var zeeAuth = createZeeAuthPlugin;
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  ZeeAuthError,
  ZeeForbiddenError,
  ZeeUnauthorizedError,
  createZeeAuthDerive,
  createZeeAuthHandler,
  createZeeAuthPlugin,
  enrichZeeUser,
  getZeeAuth,
  getZeeSession,
  getZeeUser,
  requireZeeAuth,
  requireZeeGuest,
  requireZeePermission,
  requireZeePermissions,
  requireZeeRole,
  requireZeeRoles,
  resolveZeeAuth,
  zeeAuth,
  zeeSeaAuth
});
//# sourceMappingURL=index.cjs.map
