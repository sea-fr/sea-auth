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
  createFastifyAuthPlugin: () => createFastifyAuthPlugin,
  requireFastifyAuth: () => requireFastifyAuth
});
module.exports = __toCommonJS(index_exports);
var import_http = require("@sea-auth/http");
var import_sea_auth = require("sea-auth");
function appendReplySetCookie(reply, setCookie) {
  const existing = typeof reply.getHeader === "function" ? reply.getHeader("set-cookie") : void 0;
  if (!existing) {
    reply.header("set-cookie", setCookie);
  } else if (Array.isArray(existing)) {
    reply.header("set-cookie", [...existing.map(String), setCookie]);
  } else {
    reply.header("set-cookie", [String(existing), setCookie]);
  }
}
function toWebHeaders(input) {
  const headers = new Headers();
  if (input instanceof Headers) {
    input.forEach((value, key) => headers.append(key, value));
    return headers;
  }
  for (const [key, value] of Object.entries(input)) {
    if (value === void 0) continue;
    if (Array.isArray(value)) {
      for (const item of value) {
        headers.append(key, item);
      }
    } else {
      headers.set(key, value);
    }
  }
  return headers;
}
function buildWebRequestFromFastify(request, trustProxy) {
  const headers = toWebHeaders(request.headers);
  const proto = (trustProxy ? headers.get("x-forwarded-proto")?.split(",")[0]?.trim() : void 0) ?? request.protocol ?? "http";
  const host = (trustProxy ? headers.get("x-forwarded-host")?.split(",")[0]?.trim() : void 0) ?? headers.get("host") ?? request.hostname ?? "localhost";
  const rawUrl = request.url ?? "/";
  const fullUrl = rawUrl.startsWith("http://") || rawUrl.startsWith("https://") ? rawUrl : `${proto}://${host}${rawUrl.startsWith("/") ? rawUrl : `/${rawUrl}`}`;
  const method = (request.method ?? "GET").toUpperCase();
  if (method === "GET" || method === "HEAD") {
    return new Request(fullUrl, { method, headers });
  }
  let body;
  if (request.body !== void 0 && request.body !== null) {
    body = typeof request.body === "string" ? request.body : JSON.stringify(request.body);
    if (!headers.has("content-type")) {
      headers.set("content-type", "application/json; charset=utf-8");
    }
  }
  return new Request(fullUrl, {
    method,
    headers,
    ...body !== void 0 ? { body } : {}
  });
}
async function sendWebResponseToFastify(response, reply) {
  reply.code(response.status);
  const setCookies = typeof response.headers.getSetCookie === "function" ? response.headers.getSetCookie() : (() => {
    const single = response.headers.get("set-cookie");
    return single ? [single] : [];
  })();
  response.headers.forEach((value, key) => {
    if (key.toLowerCase() === "set-cookie") return;
    reply.header(key, value);
  });
  for (const cookie of setCookies) {
    appendReplySetCookie(reply, cookie);
  }
  const text = await response.text();
  return reply.send(text.length > 0 ? text : void 0);
}
function createFastifyAuthPlugin(auth, options = {}) {
  const authHandler = (0, import_http.createAuthHandler)(auth, options);
  const trustProxy = options.trustProxy === true;
  const plugin = async function seaAuthFastifyPlugin(fastify) {
    if (auth.state === "created") {
      await auth.init();
    }
    fastify.decorateRequest("seaAuth", null);
    fastify.addHook("onRequest", async (request, reply) => {
      const resolved = await (0, import_http.resolveRequestAuth)(auth, request.headers, {
        ...request.ip !== void 0 ? { ipAddress: request.ip } : {},
        trustProxy
      });
      request.seaAuth = {
        auth,
        session: resolved.session,
        user: resolved.user
      };
      if (resolved.setCookie) {
        appendReplySetCookie(reply, resolved.setCookie);
      }
    });
    if (options.mountRoutes !== false) {
      const basePath = auth.config.basePath.endsWith("/") && auth.config.basePath.length > 1 ? auth.config.basePath.slice(0, -1) : auth.config.basePath;
      const routeHandler = async (request, reply) => {
        const webReq = buildWebRequestFromFastify(request, trustProxy);
        const webRes = await authHandler(webReq, {
          ...request.ip !== void 0 ? { ipAddress: request.ip } : {},
          ...request.body !== void 0 ? { parsedBody: request.body } : {}
        });
        return sendWebResponseToFastify(webRes, reply);
      };
      const methods = ["GET", "POST", "PUT", "PATCH", "DELETE"];
      fastify.route({ method: methods, url: basePath, handler: routeHandler });
      fastify.route({ method: methods, url: `${basePath}/*`, handler: routeHandler });
    }
  };
  Object.defineProperty(plugin, /* @__PURE__ */ Symbol.for("skip-override"), { value: true });
  return plugin;
}
function requireFastifyAuth(options = {}) {
  return async function seaAuthRequireFastify(request, reply) {
    if (request.seaAuth?.session && request.seaAuth.user) {
      return;
    }
    if (options.redirectTo !== void 0) {
      const trustedOrigins = request.seaAuth?.auth.config.trustedOrigins ?? [];
      const safeLocation = (0, import_sea_auth.validateRedirectUrl)(options.redirectTo, trustedOrigins);
      reply.redirect(safeLocation, 302);
      return;
    }
    reply.code(401).header("cache-control", "no-store").header("content-type", "application/json; charset=utf-8").send({
      error: {
        code: "AUTH_UNAUTHORIZED",
        message: "Authentication is required."
      }
    });
  };
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  createFastifyAuthPlugin,
  requireFastifyAuth
});
//# sourceMappingURL=index.cjs.map
