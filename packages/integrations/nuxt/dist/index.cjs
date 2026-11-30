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
  NuxtAuthHttpError: () => NuxtAuthHttpError,
  NuxtAuthRedirectError: () => NuxtAuthRedirectError,
  createNuxtAuthHandler: () => createNuxtAuthHandler,
  createNuxtAuthMiddleware: () => createNuxtAuthMiddleware,
  getNuxtSession: () => getNuxtSession,
  requireNuxtSession: () => requireNuxtSession
});
module.exports = __toCommonJS(index_exports);
var import_http = require("@sea-auth/http");
var import_sea_auth = require("sea-auth");
var NuxtAuthHttpError = class extends Error {
  statusCode;
  statusMessage;
  data;
  constructor(statusCode, code, message) {
    super(message);
    this.name = "NuxtAuthHttpError";
    this.statusCode = statusCode;
    this.statusMessage = message;
    this.data = { code, message };
  }
};
var NuxtAuthRedirectError = class extends Error {
  statusCode = 302;
  location;
  constructor(location) {
    super(`Redirecting to ${location}`);
    this.name = "NuxtAuthRedirectError";
    this.location = location;
  }
};
function appendNodeSetCookie(res, setCookie) {
  const existing = res.getHeader("set-cookie");
  if (!existing) {
    res.setHeader("set-cookie", setCookie);
  } else if (Array.isArray(existing)) {
    res.setHeader("set-cookie", [...existing.map(String), setCookie]);
  } else {
    res.setHeader("set-cookie", [String(existing), setCookie]);
  }
}
function createNuxtAuthHandler(auth, options = {}) {
  const webHandler = (0, import_http.createAuthHandler)(auth, options);
  const nodeHandler = (0, import_http.createNodeAuthHandler)(auth, options);
  return async function seaAuthNuxtHandler(event) {
    if (event.web?.request) {
      return webHandler(event.web.request);
    }
    if (event.node?.req && event.node?.res) {
      await nodeHandler(event.node.req, event.node.res);
      return void 0;
    }
    throw new NuxtAuthHttpError(
      500,
      "AUTH_INTERNAL_ERROR",
      "Unsupported h3 event shape: expected event.web.request or event.node.req/res."
    );
  };
}
function createNuxtAuthMiddleware(auth, options) {
  return async function seaAuthNuxtMiddleware(event) {
    const headers = event.web?.request.headers ?? event.node?.req.headers;
    if (!headers) {
      event.context.seaAuth = { auth, session: null, user: null };
      event.context.session = null;
      event.context.user = null;
      return;
    }
    const fallbackIp = event.node?.req.ip ?? event.node?.req.socket?.remoteAddress;
    const resolved = await (0, import_http.resolveRequestAuth)(auth, headers, {
      ...fallbackIp !== void 0 ? { ipAddress: fallbackIp } : {},
      ...options?.trustProxy !== void 0 ? { trustProxy: options.trustProxy } : {}
    });
    event.context.seaAuth = {
      auth,
      session: resolved.session,
      user: resolved.user
    };
    event.context.session = resolved.session;
    event.context.user = resolved.user;
    if (resolved.setCookie && event.node?.res) {
      appendNodeSetCookie(event.node.res, resolved.setCookie);
    }
  };
}
function getNuxtSession(event) {
  return {
    session: event.context.seaAuth?.session ?? event.context.session ?? null,
    user: event.context.seaAuth?.user ?? event.context.user ?? null
  };
}
function requireNuxtSession(event, options = {}) {
  const { session, user } = getNuxtSession(event);
  if (session && user) {
    return { session, user };
  }
  if (options.redirectTo !== void 0) {
    const trustedOrigins = event.context.seaAuth?.auth.config.trustedOrigins ?? [];
    const safeLocation = (0, import_sea_auth.validateRedirectUrl)(options.redirectTo, trustedOrigins);
    if (event.node?.res) {
      event.node.res.statusCode = 302;
      event.node.res.setHeader("location", safeLocation);
      event.node.res.setHeader("cache-control", "no-store");
      event.node.res.end();
    }
    throw new NuxtAuthRedirectError(safeLocation);
  }
  throw new NuxtAuthHttpError(401, "AUTH_UNAUTHORIZED", "Authentication is required.");
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  NuxtAuthHttpError,
  NuxtAuthRedirectError,
  createNuxtAuthHandler,
  createNuxtAuthMiddleware,
  getNuxtSession,
  requireNuxtSession
});
//# sourceMappingURL=index.cjs.map
