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
  appendSetCookieToResponse: () => appendSetCookieToResponse,
  applyAuthSecurityHeaders: () => applyAuthSecurityHeaders,
  createAuthHandler: () => createAuthHandler,
  createNodeAuthHandler: () => createNodeAuthHandler,
  extractClientIp: () => extractClientIp,
  isAuthBasePath: () => isAuthBasePath,
  resolveRequestAuth: () => resolveRequestAuth,
  toWebRequest: () => toWebRequest,
  writeWebResponse: () => writeWebResponse
});
module.exports = __toCommonJS(index_exports);

// src/context.ts
var import_sea_auth = require("sea-auth");
function extractClientIp(headers, fallbackIp, trustProxy = false) {
  if (trustProxy && headers) {
    const xff = (0, import_sea_auth.readHeader)(headers, "x-forwarded-for");
    if (xff) {
      const first = xff.split(",")[0]?.trim();
      if (first && first.length <= 64) return first;
    }
    const realIp = (0, import_sea_auth.readHeader)(headers, "x-real-ip")?.trim();
    if (realIp && realIp.length <= 64) return realIp;
  }
  if (fallbackIp && fallbackIp.trim().length > 0) {
    return fallbackIp.trim();
  }
  return void 0;
}
function applyAuthSecurityHeaders(headers) {
  if (!headers.has("cache-control")) {
    headers.set("cache-control", "no-store, no-cache, must-revalidate");
  }
  if (!headers.has("pragma")) {
    headers.set("pragma", "no-cache");
  }
  if (!headers.has("x-content-type-options")) {
    headers.set("x-content-type-options", "nosniff");
  }
  const existingVary = headers.get("vary");
  if (!existingVary) {
    headers.set("vary", "Cookie, Origin");
  } else if (!existingVary.toLowerCase().includes("cookie")) {
    headers.set("vary", `${existingVary}, Cookie`);
  }
}
function isAuthBasePath(pathname, basePath) {
  const normalizedBase = basePath.endsWith("/") && basePath.length > 1 ? basePath.slice(0, -1) : basePath;
  return pathname === normalizedBase || pathname.startsWith(`${normalizedBase}/`);
}
function appendSetCookieToResponse(response, setCookie) {
  try {
    response.headers.append("set-cookie", setCookie);
    return response;
  } catch {
    const clonedHeaders = new Headers(response.headers);
    clonedHeaders.append("set-cookie", setCookie);
    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers: clonedHeaders
    });
  }
}
async function resolveRequestAuth(auth, headers, options) {
  if (auth.state === "created") {
    await auth.init();
  }
  const ipAddress = extractClientIp(headers, options?.ipAddress, options?.trustProxy === true);
  const userAgent = (0, import_sea_auth.readHeader)(headers, "user-agent");
  const validated = await auth.getSession({
    headers,
    ...ipAddress !== void 0 ? { ipAddress } : {},
    ...userAgent !== void 0 ? { userAgent } : {}
  });
  if (!validated) {
    return {
      session: null,
      user: null,
      refreshed: false
    };
  }
  return {
    session: validated.session,
    user: validated.user,
    refreshed: validated.refreshed,
    ...validated.setCookie !== void 0 ? { setCookie: validated.setCookie } : {}
  };
}

// src/handler.ts
var import_sea_auth2 = require("sea-auth");
var DEFAULT_MAX_BODY_BYTES = 65536;
var MUTATING_METHODS = /* @__PURE__ */ new Set(["POST", "PUT", "PATCH", "DELETE"]);
var ALLOWED_METHODS = /* @__PURE__ */ new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]);
var NOOP_LOGGER = Object.freeze({
  debug: () => void 0,
  info: () => void 0,
  warn: () => void 0,
  error: () => void 0
});
function jsonResponse(body, status = 200, setCookies) {
  const headers = new Headers({
    "content-type": "application/json; charset=utf-8"
  });
  applyAuthSecurityHeaders(headers);
  if (setCookies) {
    for (const cookie of setCookies) {
      if (cookie) headers.append("set-cookie", cookie);
    }
  }
  return new Response(JSON.stringify(body), { status, headers });
}
function errorResponse(err) {
  if ((0, import_sea_auth2.isSeaAuthError)(err)) {
    return jsonResponse(err.toPublicJSON(), err.status);
  }
  return jsonResponse(
    {
      error: {
        code: "INTERNAL_ERROR",
        message: "An unexpected authentication error occurred."
      }
    },
    500
  );
}
async function parseJsonBody(request, maxBodyBytes, preParsed) {
  if (preParsed !== void 0) {
    if (preParsed === null) return {};
    if (typeof preParsed !== "object" || Array.isArray(preParsed)) {
      throw new import_sea_auth2.SeaAuthValidationError("VALIDATION_FAILED", "Request body must be a JSON object.");
    }
    return preParsed;
  }
  const contentLength = (0, import_sea_auth2.readHeader)(request.headers, "content-length");
  if (contentLength) {
    const declaredBytes = Number(contentLength);
    if (Number.isFinite(declaredBytes) && declaredBytes > maxBodyBytes) {
      throw new import_sea_auth2.SeaAuthValidationError(
        "VALIDATION_FAILED",
        `Request payload exceeds maximum allowed size (${maxBodyBytes} bytes).`
      );
    }
  }
  const contentType = (0, import_sea_auth2.readHeader)(request.headers, "content-type") ?? "";
  const text = await request.text();
  if (text.trim().length === 0) {
    return {};
  }
  const byteLength = new TextEncoder().encode(text).byteLength;
  if (byteLength > maxBodyBytes) {
    throw new import_sea_auth2.SeaAuthValidationError(
      "VALIDATION_FAILED",
      `Request payload exceeds maximum allowed size (${maxBodyBytes} bytes).`
    );
  }
  if (contentType && !contentType.toLowerCase().includes("application/json")) {
    throw new import_sea_auth2.SeaAuthValidationError(
      "VALIDATION_FAILED",
      "Content-Type must be application/json."
    );
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new import_sea_auth2.SeaAuthValidationError("VALIDATION_FAILED", "Malformed JSON request body.");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new import_sea_auth2.SeaAuthValidationError("VALIDATION_FAILED", "Request body must be a JSON object.");
  }
  return parsed;
}
function readOptionalString(obj, key) {
  const value = obj[key];
  if (value === void 0) return void 0;
  if (typeof value !== "string") {
    throw new import_sea_auth2.SeaAuthValidationError("VALIDATION_FAILED", `Field "${key}" must be a string.`);
  }
  return value;
}
function readRequiredString(obj, key) {
  const value = obj[key];
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new import_sea_auth2.SeaAuthValidationError("VALIDATION_FAILED", `Field "${key}" is required.`);
  }
  return value;
}
function readOptionalBoolean(obj, key) {
  const value = obj[key];
  if (value === void 0) return void 0;
  if (typeof value !== "boolean") {
    throw new import_sea_auth2.SeaAuthValidationError("VALIDATION_FAILED", `Field "${key}" must be a boolean.`);
  }
  return value;
}
function readOptionalRecord(obj, key) {
  const value = obj[key];
  if (value === void 0) return void 0;
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new import_sea_auth2.SeaAuthValidationError("VALIDATION_FAILED", `Field "${key}" must be an object.`);
  }
  return value;
}
function normalizeRelativeRoute(pathname, basePath) {
  const cleanBase = basePath.endsWith("/") && basePath.length > 1 ? basePath.slice(0, -1) : basePath;
  const sub = pathname.slice(cleanBase.length) || "/";
  return sub.length > 1 && sub.endsWith("/") ? sub.slice(0, -1) : sub;
}
function createAuthHandler(auth, options = {}) {
  const trustProxy = options.trustProxy === true;
  const checkOrigin = options.checkOrigin !== false;
  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  const exposeTokensInBody = options.exposeTokensInBody === true;
  return async function seaAuthFetchHandler(request, context) {
    try {
      if (auth.state === "created") {
        await auth.init();
      }
      const method = request.method.toUpperCase();
      const url = new URL(request.url);
      const basePath = auth.config.basePath;
      if (!isAuthBasePath(url.pathname, basePath)) {
        return jsonResponse(
          { error: { code: "NOT_FOUND", message: "Authentication route not found." } },
          404
        );
      }
      if (!ALLOWED_METHODS.has(method)) {
        return jsonResponse(
          { error: { code: "METHOD_NOT_ALLOWED", message: "HTTP method not allowed." } },
          405
        );
      }
      if (method === "OPTIONS") {
        const reqOrigin = (0, import_sea_auth2.readHeader)(request.headers, "origin");
        const headers = new Headers();
        applyAuthSecurityHeaders(headers);
        if (reqOrigin && auth.config.trustedOrigins.includes(reqOrigin)) {
          headers.set("access-control-allow-origin", reqOrigin);
          headers.set("access-control-allow-credentials", "true");
          headers.set("access-control-allow-methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS");
          headers.set("access-control-allow-headers", "Content-Type, Authorization, X-CSRF-Token");
        }
        return new Response(null, { status: 204, headers });
      }
      if (checkOrigin && MUTATING_METHODS.has(method)) {
        (0, import_sea_auth2.validateRequestOrigin)(request.headers, auth.config.trustedOrigins);
      }
      const ipAddress = extractClientIp(request.headers, context?.ipAddress, trustProxy);
      const userAgent = (0, import_sea_auth2.readHeader)(request.headers, "user-agent");
      const relativePath = normalizeRelativeRoute(url.pathname, basePath);
      const requestId = (0, import_sea_auth2.readHeader)(request.headers, "x-request-id") ?? crypto.randomUUID();
      const requestCtx = {
        request,
        url,
        method,
        headers: request.headers,
        requestId,
        ...ipAddress !== void 0 ? { ipAddress } : {},
        ...userAgent !== void 0 ? { userAgent } : {}
      };
      const shortCircuit = await auth.plugins.runOnRequest(requestCtx);
      if (shortCircuit instanceof Response) {
        applyAuthSecurityHeaders(shortCircuit.headers);
        return shortCircuit;
      }
      if (method === "GET" && relativePath === "/health") {
        return jsonResponse({
          ok: auth.state === "ready",
          state: auth.state,
          version: auth.version
        });
      }
      if (method === "POST" && relativePath === "/sign-up") {
        const body = await parseJsonBody(request, maxBodyBytes, context?.parsedBody);
        const name = body["name"] === null ? null : readOptionalString(body, "name");
        const metadata = readOptionalRecord(body, "metadata");
        const redirectTo = readOptionalString(body, "redirectTo");
        const result = await auth.signUp({
          email: readRequiredString(body, "email"),
          password: readRequiredString(body, "password"),
          ...name !== void 0 ? { name } : {},
          ...metadata !== void 0 ? { metadata } : {},
          ...redirectTo !== void 0 ? { redirectTo } : {},
          headers: request.headers,
          ...ipAddress !== void 0 ? { ipAddress } : {},
          ...userAgent !== void 0 ? { userAgent } : {}
        });
        return jsonResponse(
          {
            user: result.user,
            session: result.session,
            requiresEmailVerification: result.requiresEmailVerification,
            ...exposeTokensInBody && result.token !== void 0 ? { token: result.token } : {}
          },
          201,
          result.setCookie ? [result.setCookie] : void 0
        );
      }
      if (method === "POST" && relativePath === "/sign-in") {
        const body = await parseJsonBody(request, maxBodyBytes, context?.parsedBody);
        const result = await auth.signIn({
          email: readRequiredString(body, "email"),
          password: readRequiredString(body, "password"),
          headers: request.headers,
          ...ipAddress !== void 0 ? { ipAddress } : {},
          ...userAgent !== void 0 ? { userAgent } : {}
        });
        return jsonResponse(
          {
            user: result.user,
            session: result.session,
            ...exposeTokensInBody ? { token: result.token } : {}
          },
          200,
          [result.setCookie]
        );
      }
      if (method === "POST" && relativePath === "/sign-out") {
        const result = await auth.signOut({ headers: request.headers });
        return jsonResponse({ revoked: result.revoked }, 200, [result.clearCookie]);
      }
      if (method === "GET" && relativePath === "/session") {
        const result = await auth.getSession({
          headers: request.headers,
          ...ipAddress !== void 0 ? { ipAddress } : {},
          ...userAgent !== void 0 ? { userAgent } : {}
        });
        if (!result) {
          return jsonResponse({ session: null, user: null }, 200);
        }
        return jsonResponse(
          {
            session: result.session,
            user: result.user,
            refreshed: result.refreshed
          },
          200,
          result.setCookie ? [result.setCookie] : void 0
        );
      }
      if (method === "POST" && relativePath === "/session/refresh") {
        const body = await parseJsonBody(request, maxBodyBytes, context?.parsedBody);
        const rotateToken = readOptionalBoolean(body, "rotateToken");
        const result = await auth.refreshSession({
          headers: request.headers,
          ...rotateToken !== void 0 ? { rotateToken } : {},
          ...ipAddress !== void 0 ? { ipAddress } : {},
          ...userAgent !== void 0 ? { userAgent } : {}
        });
        return jsonResponse(
          {
            session: result.session,
            user: result.user,
            rotated: result.rotated,
            ...exposeTokensInBody && result.token !== void 0 ? { token: result.token } : {}
          },
          200,
          [result.setCookie]
        );
      }
      if (method === "GET" && relativePath === "/sessions") {
        const sessions = await auth.listSessions({ headers: request.headers });
        return jsonResponse({ sessions }, 200);
      }
      if (method === "DELETE" && relativePath.startsWith("/sessions/")) {
        const sessionId = decodeURIComponent(relativePath.slice("/sessions/".length));
        if (!sessionId) {
          throw new import_sea_auth2.SeaAuthValidationError("VALIDATION_FAILED", "Session ID is required.");
        }
        const revoked = await auth.revokeSession({ headers: request.headers, sessionId });
        return jsonResponse({ revoked }, 200);
      }
      if (method === "POST" && relativePath === "/sessions/revoke") {
        const body = await parseJsonBody(request, maxBodyBytes, context?.parsedBody);
        const sessionId = readRequiredString(body, "sessionId");
        const revoked = await auth.revokeSession({ headers: request.headers, sessionId });
        return jsonResponse({ revoked }, 200);
      }
      if (method === "POST" && relativePath === "/sessions/revoke-all") {
        const body = await parseJsonBody(request, maxBodyBytes, context?.parsedBody);
        const exceptCurrent = readOptionalBoolean(body, "exceptCurrent");
        const count = await auth.revokeAllSessions({
          headers: request.headers,
          ...exceptCurrent !== void 0 ? { exceptCurrent } : {}
        });
        return jsonResponse({ revokedCount: count }, 200);
      }
      if (method === "POST" && relativePath === "/password/change") {
        const body = await parseJsonBody(request, maxBodyBytes, context?.parsedBody);
        const revokeOtherSessions = readOptionalBoolean(body, "revokeOtherSessions");
        const result = await auth.changePassword({
          headers: request.headers,
          currentPassword: readRequiredString(body, "currentPassword"),
          newPassword: readRequiredString(body, "newPassword"),
          ...revokeOtherSessions !== void 0 ? { revokeOtherSessions } : {}
        });
        return jsonResponse(
          {
            session: result.session,
            revokedOtherSessions: result.revokedOtherSessions,
            ...exposeTokensInBody ? { token: result.token } : {}
          },
          200,
          [result.setCookie]
        );
      }
      if (method === "POST" && relativePath === "/password/forgot") {
        const body = await parseJsonBody(request, maxBodyBytes, context?.parsedBody);
        const redirectTo = readOptionalString(body, "redirectTo");
        const result = await auth.requestPasswordReset({
          email: readRequiredString(body, "email"),
          ...redirectTo !== void 0 ? { redirectTo } : {},
          headers: request.headers,
          ...ipAddress !== void 0 ? { ipAddress } : {}
        });
        return jsonResponse(result, 200);
      }
      if (method === "POST" && relativePath === "/password/reset") {
        const body = await parseJsonBody(request, maxBodyBytes, context?.parsedBody);
        const result = await auth.resetPassword({
          token: readRequiredString(body, "token"),
          newPassword: readRequiredString(body, "newPassword")
        });
        return jsonResponse(result, 200);
      }
      if (method === "POST" && relativePath === "/email/verify/request") {
        const body = await parseJsonBody(request, maxBodyBytes, context?.parsedBody);
        const email = readOptionalString(body, "email");
        const redirectTo = readOptionalString(body, "redirectTo");
        const result = await auth.requestEmailVerification({
          headers: request.headers,
          ...email !== void 0 ? { email } : {},
          ...redirectTo !== void 0 ? { redirectTo } : {}
        });
        return jsonResponse(result, 200);
      }
      if (method === "POST" && relativePath === "/email/verify") {
        const body = await parseJsonBody(request, maxBodyBytes, context?.parsedBody);
        const result = await auth.verifyEmail({
          token: readRequiredString(body, "token")
        });
        return jsonResponse({ user: result.user }, 200);
      }
      if (method === "PATCH" && relativePath === "/account") {
        const body = await parseJsonBody(request, maxBodyBytes, context?.parsedBody);
        const name = body["name"] === null ? null : readOptionalString(body, "name");
        const metadata = readOptionalRecord(body, "metadata");
        const user = await auth.updateAccount({
          headers: request.headers,
          ...name !== void 0 ? { name } : {},
          ...metadata !== void 0 ? { metadata } : {}
        });
        return jsonResponse({ user }, 200);
      }
      if (method === "DELETE" && relativePath === "/account" || method === "POST" && relativePath === "/account/delete") {
        const body = await parseJsonBody(request, maxBodyBytes, context?.parsedBody);
        const result = await auth.deleteAccount({
          headers: request.headers,
          currentPassword: readRequiredString(body, "currentPassword")
        });
        return jsonResponse({ deleted: result.deleted }, 200, [result.clearCookie]);
      }
      const pluginRoute = auth.matchRoute(method, url.pathname);
      if (pluginRoute) {
        if (pluginRoute.requireAuth) {
          const current = await auth.getSession({ headers: request.headers });
          if (!current) {
            throw new import_sea_auth2.SeaAuthAuthenticationError("AUTH_SESSION_NOT_FOUND");
          }
        }
        const pluginCtx = Object.freeze({
          coreVersion: auth.version,
          config: auth.config,
          events: auth.events,
          logger: NOOP_LOGGER,
          getExtension: (pluginId) => auth.plugins.getExtension(pluginId)
        });
        const rawResult = await pluginRoute.handler(requestCtx, pluginCtx);
        if (rawResult instanceof Response) {
          applyAuthSecurityHeaders(rawResult.headers);
          return rawResult;
        }
        return jsonResponse(rawResult ?? { ok: true }, 200);
      }
      return jsonResponse(
        { error: { code: "NOT_FOUND", message: "Authentication route not found." } },
        404
      );
    } catch (err) {
      if (options.onError) {
        try {
          await options.onError(err, request);
        } catch {
        }
      }
      if (err instanceof import_sea_auth2.SeaAuthError || err instanceof import_sea_auth2.SeaAuthSecurityError) {
        return errorResponse(err);
      }
      return errorResponse(err);
    }
  };
}

// src/node-bridge.ts
function concatUint8Arrays(chunks, totalLength) {
  const combined = new Uint8Array(totalLength);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return combined;
}
async function toWebRequest(req, options) {
  const trustProxy = options?.trustProxy === true;
  const maxBodyBytes = options?.maxBodyBytes ?? 65536;
  const headers = new Headers();
  for (const [key, value] of Object.entries(req.headers)) {
    if (value === void 0) continue;
    if (Array.isArray(value)) {
      for (const v of value) headers.append(key, v);
    } else {
      headers.set(key, value);
    }
  }
  const forwardedProto = trustProxy ? headers.get("x-forwarded-proto")?.split(",")[0]?.trim() : void 0;
  const proto = forwardedProto || (req.socket?.encrypted ? "https" : "http");
  const host = (trustProxy ? headers.get("x-forwarded-host") : void 0) || headers.get("host") || "localhost";
  const rawPath = req.originalUrl || req.url || "/";
  const url = `${proto}://${host}${rawPath.startsWith("/") ? rawPath : `/${rawPath}`}`;
  const method = (req.method || "GET").toUpperCase();
  if (req.body !== void 0 && method !== "GET" && method !== "HEAD") {
    const request = new Request(url, { method, headers });
    return { request, parsedBody: req.body };
  }
  if (method === "GET" || method === "HEAD") {
    return { request: new Request(url, { method, headers }) };
  }
  const chunks = [];
  const textEncoder = new TextEncoder();
  let totalBytes = 0;
  let storedBytes = 0;
  await new Promise((resolve, reject) => {
    req.on("data", (chunk) => {
      const bytes = typeof chunk === "string" ? textEncoder.encode(chunk) : chunk;
      totalBytes += bytes.byteLength;
      if (totalBytes <= maxBodyBytes + 1) {
        chunks.push(bytes);
        storedBytes += bytes.byteLength;
      }
    });
    req.on("end", () => resolve());
    req.on("error", (err) => reject(err));
  });
  const rawBody = concatUint8Arrays(chunks, storedBytes);
  return {
    request: new Request(url, {
      method,
      headers,
      body: rawBody.byteLength > 0 ? new Uint8Array(rawBody) : null
    })
  };
}
async function writeWebResponse(response, res) {
  res.statusCode = response.status;
  const setCookies = typeof response.headers.getSetCookie === "function" ? response.headers.getSetCookie() : [];
  response.headers.forEach((value, key) => {
    if (key.toLowerCase() === "set-cookie") return;
    res.setHeader(key, value);
  });
  if (setCookies.length > 0) {
    res.setHeader("set-cookie", setCookies);
  } else {
    const single = response.headers.get("set-cookie");
    if (single) {
      res.setHeader("set-cookie", single);
    }
  }
  if (!response.body) {
    res.end();
    return;
  }
  const payload = new Uint8Array(await response.arrayBuffer());
  res.end(payload);
}
function createNodeAuthHandler(auth, options = {}) {
  const fetchHandler = createAuthHandler(auth, options);
  return async function nodeAuthHandler(req, res) {
    const { request, parsedBody } = await toWebRequest(req, {
      ...options.trustProxy !== void 0 ? { trustProxy: options.trustProxy } : {},
      ...options.maxBodyBytes !== void 0 ? { maxBodyBytes: options.maxBodyBytes } : {}
    });
    const fallbackIp = req.ip ?? req.socket?.remoteAddress;
    const response = await fetchHandler(request, {
      ...fallbackIp !== void 0 ? { ipAddress: fallbackIp } : {},
      ...parsedBody !== void 0 ? { parsedBody } : {}
    });
    await writeWebResponse(response, res);
  };
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  appendSetCookieToResponse,
  applyAuthSecurityHeaders,
  createAuthHandler,
  createNodeAuthHandler,
  extractClientIp,
  isAuthBasePath,
  resolveRequestAuth,
  toWebRequest,
  writeWebResponse
});
//# sourceMappingURL=index.cjs.map
