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
  createExpressAuthHandler: () => createExpressAuthHandler,
  createExpressAuthMiddleware: () => createExpressAuthMiddleware,
  requireExpressAuth: () => requireExpressAuth
});
module.exports = __toCommonJS(index_exports);
var import_http = require("@sea-auth/http");
var import_sea_auth = require("sea-auth");
function createExpressAuthMiddleware(auth, options) {
  return async function seaAuthExpressMiddleware(req, res, next) {
    try {
      const fallbackIp = req.ip ?? req.socket?.remoteAddress;
      const resolved = await (0, import_http.resolveRequestAuth)(auth, req.headers, {
        ...fallbackIp !== void 0 ? { ipAddress: fallbackIp } : {},
        ...options?.trustProxy !== void 0 ? { trustProxy: options.trustProxy } : {}
      });
      req.seaAuth = {
        auth,
        session: resolved.session,
        user: resolved.user
      };
      if (resolved.setCookie) {
        if (typeof res.append === "function") {
          res.append("Set-Cookie", resolved.setCookie);
        } else {
          const existing = res.getHeader("set-cookie");
          if (!existing) {
            res.setHeader("set-cookie", resolved.setCookie);
          } else if (Array.isArray(existing)) {
            res.setHeader("set-cookie", [...existing.map(String), resolved.setCookie]);
          } else {
            res.setHeader("set-cookie", [String(existing), resolved.setCookie]);
          }
        }
      }
      next();
    } catch (err) {
      next(err);
    }
  };
}
function createExpressAuthHandler(auth, options = {}) {
  const nodeHandler = (0, import_http.createNodeAuthHandler)(auth, options);
  return async function seaAuthExpressRouteHandler(req, res, next) {
    try {
      await nodeHandler(req, res);
    } catch (err) {
      next(err);
    }
  };
}
function requireExpressAuth(options = {}) {
  return function seaAuthRequireExpress(req, res, next) {
    if (req.seaAuth?.session && req.seaAuth.user) {
      next();
      return;
    }
    if (options.redirectTo !== void 0) {
      const trustedOrigins = req.seaAuth?.auth.config.trustedOrigins ?? [];
      const safeLocation = (0, import_sea_auth.validateRedirectUrl)(options.redirectTo, trustedOrigins);
      if (typeof res.redirect === "function") {
        res.redirect(302, safeLocation);
      } else {
        res.statusCode = 302;
        res.setHeader("location", safeLocation);
        res.end();
      }
      return;
    }
    const payload = {
      error: {
        code: "AUTH_UNAUTHORIZED",
        message: "Authentication is required."
      }
    };
    res.setHeader("cache-control", "no-store");
    if (typeof res.status === "function" && typeof res.json === "function") {
      res.status(401);
      res.json(payload);
    } else {
      res.statusCode = 401;
      res.setHeader("content-type", "application/json; charset=utf-8");
      res.end(JSON.stringify(payload));
    }
  };
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  createExpressAuthHandler,
  createExpressAuthMiddleware,
  requireExpressAuth
});
//# sourceMappingURL=index.cjs.map
