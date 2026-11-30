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
  createElysiaAuthDerive: () => createElysiaAuthDerive,
  createElysiaAuthHandler: () => createElysiaAuthHandler,
  createElysiaAuthPlugin: () => createElysiaAuthPlugin,
  requireElysiaAuth: () => requireElysiaAuth
});
module.exports = __toCommonJS(index_exports);
var import_http = require("@sea-auth/http");
var import_sea_auth = require("sea-auth");
function createElysiaAuthHandler(auth, options = {}) {
  const handler = (0, import_http.createAuthHandler)(auth, options);
  return async function seaAuthElysiaHandler({ request }) {
    return handler(request);
  };
}
function createElysiaAuthDerive(auth, options) {
  return async function seaAuthElysiaDerive({ request, set }) {
    const resolved = await (0, import_http.resolveRequestAuth)(auth, request.headers, {
      ...options?.trustProxy !== void 0 ? { trustProxy: options.trustProxy } : {}
    });
    if (resolved.setCookie) {
      const existing = set.headers["set-cookie"];
      if (!existing) {
        set.headers["set-cookie"] = resolved.setCookie;
      } else if (Array.isArray(existing)) {
        set.headers["set-cookie"] = [...existing, resolved.setCookie];
      } else {
        set.headers["set-cookie"] = [String(existing), resolved.setCookie];
      }
    }
    const seaAuth = {
      auth,
      session: resolved.session,
      user: resolved.user
    };
    return {
      seaAuth,
      session: resolved.session,
      user: resolved.user
    };
  };
}
function requireElysiaAuth(options = {}) {
  return function seaAuthRequireElysia(context) {
    if (context.seaAuth?.session && context.seaAuth.user) {
      return void 0;
    }
    if (options.redirectTo !== void 0) {
      const trustedOrigins = context.seaAuth?.auth.config.trustedOrigins ?? [];
      const safeLocation = (0, import_sea_auth.validateRedirectUrl)(options.redirectTo, trustedOrigins);
      return new Response(null, {
        status: 302,
        headers: {
          location: safeLocation,
          "cache-control": "no-store"
        }
      });
    }
    return new Response(
      JSON.stringify({
        error: {
          code: "AUTH_UNAUTHORIZED",
          message: "Authentication is required."
        }
      }),
      {
        status: 401,
        headers: {
          "content-type": "application/json; charset=utf-8",
          "cache-control": "no-store"
        }
      }
    );
  };
}
function createElysiaAuthPlugin(auth, options = {}) {
  return {
    basePath: auth.config.basePath,
    handler: createElysiaAuthHandler(auth, options),
    derive: createElysiaAuthDerive(
      auth,
      options.trustProxy !== void 0 ? { trustProxy: options.trustProxy } : void 0
    ),
    requireAuth: requireElysiaAuth
  };
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  createElysiaAuthDerive,
  createElysiaAuthHandler,
  createElysiaAuthPlugin,
  requireElysiaAuth
});
//# sourceMappingURL=index.cjs.map
