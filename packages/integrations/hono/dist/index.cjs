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
  createHonoAuthHandler: () => createHonoAuthHandler,
  createHonoAuthMiddleware: () => createHonoAuthMiddleware,
  requireHonoAuth: () => requireHonoAuth
});
module.exports = __toCommonJS(index_exports);
var import_http = require("@sea-auth/http");
var import_sea_auth = require("sea-auth");
function createHonoAuthMiddleware(auth, options) {
  return async function seaAuthHonoMiddleware(c, next) {
    const resolved = await (0, import_http.resolveRequestAuth)(auth, c.req.raw.headers, {
      ...options?.trustProxy !== void 0 ? { trustProxy: options.trustProxy } : {}
    });
    const locals = {
      auth,
      session: resolved.session,
      user: resolved.user
    };
    c.set("seaAuth", locals);
    c.set("session", resolved.session);
    c.set("user", resolved.user);
    await next();
    if (resolved.setCookie) {
      if (typeof c.header === "function") {
        c.header("Set-Cookie", resolved.setCookie, { append: true });
      }
      if (c.res) {
        const existing = c.res.headers.get("set-cookie");
        if (!existing || !existing.includes(resolved.setCookie)) {
          c.res = (0, import_http.appendSetCookieToResponse)(c.res, resolved.setCookie);
        }
      }
    }
  };
}
function createHonoAuthHandler(auth, options = {}) {
  const handler = (0, import_http.createAuthHandler)(auth, options);
  return async function seaAuthHonoRouteHandler(c) {
    return handler(c.req.raw);
  };
}
function requireHonoAuth(options = {}) {
  return async function seaAuthRequireHono(c, next) {
    const seaAuth = c.get("seaAuth");
    if (seaAuth?.session && seaAuth.user) {
      await next();
      return;
    }
    if (options.redirectTo !== void 0) {
      const trustedOrigins = seaAuth?.auth.config.trustedOrigins ?? [];
      const safeLocation = (0, import_sea_auth.validateRedirectUrl)(options.redirectTo, trustedOrigins);
      return c.redirect(safeLocation, 302);
    }
    return c.json(
      {
        error: {
          code: "AUTH_UNAUTHORIZED",
          message: "Authentication is required."
        }
      },
      401,
      { "cache-control": "no-store" }
    );
  };
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  createHonoAuthHandler,
  createHonoAuthMiddleware,
  requireHonoAuth
});
//# sourceMappingURL=index.cjs.map
