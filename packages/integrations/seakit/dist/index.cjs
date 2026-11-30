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
  SeakitAuthHttpError: () => SeakitAuthHttpError,
  SeakitAuthRedirect: () => SeakitAuthRedirect,
  createSeaAuthEndpoint: () => createSeaAuthEndpoint,
  createSeaAuthHandle: () => createSeaAuthHandle,
  requirePermission: () => requirePermission,
  requireSession: () => requireSession
});
module.exports = __toCommonJS(index_exports);
var import_http = require("@sea-auth/http");
var import_sea_auth = require("sea-auth");
var SeakitAuthHttpError = class extends Error {
  status;
  body;
  constructor(status, message, code) {
    super(message);
    this.name = "HttpError";
    this.status = status;
    this.body = code !== void 0 ? { message, code } : { message };
  }
};
var SeakitAuthRedirect = class {
  status;
  location;
  constructor(status, location) {
    this.status = status;
    this.location = location;
  }
};
function getSafeClientAddress(event) {
  try {
    return event.getClientAddress();
  } catch {
    return void 0;
  }
}
function createSeaAuthHandle(auth, options = {}) {
  const handleAuthRoutes = options.handleAuthRoutes !== false;
  const authHandler = (0, import_http.createAuthHandler)(auth, options);
  return async function seaAuthSeakitHandle({ event, resolve }) {
    const clientIp = getSafeClientAddress(event);
    if (handleAuthRoutes && (0, import_http.isAuthBasePath)(event.url.pathname, auth.config.basePath)) {
      return authHandler(event.request, {
        ...clientIp !== void 0 ? { ipAddress: clientIp } : {}
      });
    }
    const headers = new Headers(event.request.headers);
    if (!headers.has("cookie")) {
      const cookieVal = event.cookies.get(auth.config.cookie.name);
      if (cookieVal) {
        headers.set("cookie", `${auth.config.cookie.name}=${encodeURIComponent(cookieVal)}`);
      }
    }
    const resolved = await (0, import_http.resolveRequestAuth)(auth, headers, {
      ...clientIp !== void 0 ? { ipAddress: clientIp } : {},
      ...options.trustProxy !== void 0 ? { trustProxy: options.trustProxy } : {}
    });
    event.locals.session = resolved.session;
    event.locals.user = resolved.user;
    event.locals.auth = {
      auth,
      session: resolved.session,
      user: resolved.user
    };
    const response = await resolve(event);
    if (resolved.setCookie) {
      return (0, import_http.appendSetCookieToResponse)(response, resolved.setCookie);
    }
    return response;
  };
}
function createSeaAuthEndpoint(auth, options = {}) {
  const authHandler = (0, import_http.createAuthHandler)(auth, options);
  const dispatch = (event) => {
    const clientIp = getSafeClientAddress(event);
    return authHandler(event.request, {
      ...clientIp !== void 0 ? { ipAddress: clientIp } : {}
    });
  };
  return {
    GET: dispatch,
    POST: dispatch,
    PUT: dispatch,
    PATCH: dispatch,
    DELETE: dispatch,
    OPTIONS: dispatch
  };
}
function requireSession(event, options = {}) {
  const session = event.locals.session ?? event.locals.auth?.session ?? null;
  const user = event.locals.user ?? event.locals.auth?.user ?? null;
  if (session && user) {
    return { session, user };
  }
  if (options.redirectTo !== void 0) {
    const trustedOrigins = event.locals.auth?.auth.config.trustedOrigins ?? [];
    const safeLocation = (0, import_sea_auth.validateRedirectUrl)(options.redirectTo, trustedOrigins);
    if (options.redirect) {
      options.redirect(302, safeLocation);
    }
    throw new SeakitAuthRedirect(302, safeLocation);
  }
  if (options.error) {
    options.error(401, { message: "Authentication is required.", code: "AUTH_UNAUTHORIZED" });
  }
  throw new SeakitAuthHttpError(401, "Authentication is required.", "AUTH_UNAUTHORIZED");
}
function defaultPermissionCheck(user, permission) {
  const meta = user.metadata;
  if (!meta) return false;
  const perms = meta["permissions"];
  if (Array.isArray(perms) && perms.includes(permission)) {
    return true;
  }
  const roles = meta["roles"];
  if (Array.isArray(roles) && roles.includes("admin")) {
    return true;
  }
  return false;
}
async function requirePermission(event, permission, options = {}) {
  const { session, user } = requireSession(event, {
    ...options.error !== void 0 ? { error: options.error } : {}
  });
  const allowed = options.check ? await options.check(user, session, permission) : defaultPermissionCheck(user, permission);
  if (allowed) {
    return { session, user };
  }
  const failureBody = {
    code: "AUTHZ_FORBIDDEN",
    message: `Missing required permission: "${permission}".`
  };
  if (options.asActionFailure) {
    if (options.fail) {
      return options.fail(403, failureBody);
    }
    return { status: 403, data: failureBody };
  }
  if (options.error) {
    options.error(403, failureBody);
  }
  throw new SeakitAuthHttpError(403, failureBody.message, failureBody.code);
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  SeakitAuthHttpError,
  SeakitAuthRedirect,
  createSeaAuthEndpoint,
  createSeaAuthHandle,
  requirePermission,
  requireSession
});
//# sourceMappingURL=index.cjs.map
