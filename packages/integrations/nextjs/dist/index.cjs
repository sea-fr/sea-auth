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
  NextAuthRedirectError: () => NextAuthRedirectError,
  NextAuthUnauthorizedError: () => NextAuthUnauthorizedError,
  createNextRouteHandler: () => createNextRouteHandler,
  getServerSession: () => getServerSession,
  hasSessionCookie: () => hasSessionCookie,
  requireServerSession: () => requireServerSession
});
module.exports = __toCommonJS(index_exports);
var import_http = require("@sea-auth/http");
var import_sea_auth = require("sea-auth");
var NextAuthUnauthorizedError = class extends Error {
  status = 401;
  code = "AUTH_UNAUTHORIZED";
  constructor(message = "Authentication is required.") {
    super(message);
    this.name = "NextAuthUnauthorizedError";
  }
};
var NextAuthRedirectError = class extends Error {
  status = 302;
  location;
  constructor(location) {
    super(`Redirecting to ${location}`);
    this.name = "NextAuthRedirectError";
    this.location = location;
  }
};
function createNextRouteHandler(auth, options = {}) {
  const handler = (0, import_http.createAuthHandler)(auth, options);
  const methodHandler = async (request) => handler(request);
  return {
    GET: methodHandler,
    POST: methodHandler,
    PUT: methodHandler,
    PATCH: methodHandler,
    DELETE: methodHandler
  };
}
async function getServerSession(auth, headersSource, options) {
  const resolvedHeaders = typeof headersSource === "function" ? await headersSource() : await headersSource;
  return (0, import_http.resolveRequestAuth)(auth, resolvedHeaders, {
    ...options?.trustProxy !== void 0 ? { trustProxy: options.trustProxy } : {}
  });
}
async function requireServerSession(auth, headersSource, options = {}) {
  const resolved = await getServerSession(auth, headersSource, {
    ...options.trustProxy !== void 0 ? { trustProxy: options.trustProxy } : {}
  });
  if (resolved.session && resolved.user) {
    return {
      session: resolved.session,
      user: resolved.user,
      ...resolved.setCookie !== void 0 ? { setCookie: resolved.setCookie } : {}
    };
  }
  if (options.redirectTo !== void 0) {
    const safeLocation = (0, import_sea_auth.validateRedirectUrl)(options.redirectTo, auth.config.trustedOrigins);
    if (options.redirect) {
      options.redirect(safeLocation);
    }
    throw new NextAuthRedirectError(safeLocation);
  }
  throw new NextAuthUnauthorizedError();
}
function hasSessionCookie(requestOrHeaders, cookieName = "sea_auth_session") {
  const headers = requestOrHeaders instanceof Request ? requestOrHeaders.headers : requestOrHeaders;
  const rawCookie = (0, import_sea_auth.readHeader)(headers, "cookie");
  if (!rawCookie) return false;
  const parsed = (0, import_sea_auth.parseCookies)(rawCookie);
  const direct = parsed[cookieName];
  if (typeof direct === "string" && direct.trim().length > 0) {
    return true;
  }
  if (!cookieName.startsWith("__Host-")) {
    const hostPrefixed = parsed[`__Host-${cookieName}`];
    return typeof hostPrefixed === "string" && hostPrefixed.trim().length > 0;
  }
  return false;
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  NextAuthRedirectError,
  NextAuthUnauthorizedError,
  createNextRouteHandler,
  getServerSession,
  hasSessionCookie,
  requireServerSession
});
//# sourceMappingURL=index.cjs.map
