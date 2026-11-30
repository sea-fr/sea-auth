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
  SeaAuthClientError: () => SeaAuthClientError,
  createAuthClient: () => createAuthClient,
  createClientPlugin: () => createClientPlugin,
  createFetchTransport: () => createFetchTransport,
  isSeaAuthClientError: () => isSeaAuthClientError,
  normalizeBasePath: () => normalizeBasePath,
  normalizeBaseUrl: () => normalizeBaseUrl,
  parseServerErrorPayload: () => parseServerErrorPayload,
  unwrapResult: () => unwrapResult
});
module.exports = __toCommonJS(index_exports);

// src/errors.ts
var SeaAuthClientError = class extends Error {
  code;
  status;
  details;
  retryable;
  constructor(options) {
    super(options.message, options.cause !== void 0 ? { cause: options.cause } : void 0);
    this.name = "SeaAuthClientError";
    this.code = options.code;
    this.status = options.status;
    this.retryable = options.retryable ?? (options.status === 0 || options.status === 429 || options.status >= 500);
    if (options.details !== void 0) {
      this.details = options.details;
    }
    Object.setPrototypeOf(this, new.target.prototype);
  }
  toJSON() {
    return {
      name: this.name,
      code: this.code,
      status: this.status,
      message: this.message,
      retryable: this.retryable,
      ...this.details !== void 0 ? { details: this.details } : {}
    };
  }
};
function isSeaAuthClientError(value) {
  return value instanceof SeaAuthClientError;
}
function parseServerErrorPayload(status, payload, fallbackMessage = "Authentication request failed.") {
  if (payload && typeof payload === "object" && !Array.isArray(payload)) {
    const root = payload;
    const errObj = root["error"] && typeof root["error"] === "object" && !Array.isArray(root["error"]) ? root["error"] : root;
    const code = typeof errObj["code"] === "string" && errObj["code"].trim().length > 0 ? errObj["code"] : status === 401 ? "AUTH_UNAUTHORIZED" : status === 403 ? "AUTH_FORBIDDEN" : status === 429 ? "RATE_LIMIT_EXCEEDED" : "HTTP_ERROR";
    const message = typeof errObj["message"] === "string" && errObj["message"].trim().length > 0 ? errObj["message"] : fallbackMessage;
    const details = errObj["details"] && typeof errObj["details"] === "object" && !Array.isArray(errObj["details"]) ? errObj["details"] : void 0;
    return new SeaAuthClientError({
      code,
      message,
      status,
      ...details !== void 0 ? { details } : {}
    });
  }
  return new SeaAuthClientError({
    code: status === 401 ? "AUTH_UNAUTHORIZED" : status === 403 ? "AUTH_FORBIDDEN" : "HTTP_ERROR",
    message: fallbackMessage,
    status
  });
}

// src/transport.ts
var DEFAULT_BASE_PATH = "/api/auth";
var DEFAULT_TIMEOUT_MS = 15e3;
var ALLOWED_BASE_PROTOCOLS = /* @__PURE__ */ new Set(["http:", "https:"]);
function normalizeBaseUrl(baseURL) {
  if (baseURL === void 0 || baseURL.trim() === "") {
    return "";
  }
  const trimmed = baseURL.trim();
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new SeaAuthClientError({
      code: "CLIENT_INVALID_BASE_URL",
      message: `Invalid baseURL "${baseURL}". Expected an http:// or https:// URL.`,
      status: 0,
      retryable: false
    });
  }
  if (!ALLOWED_BASE_PROTOCOLS.has(parsed.protocol)) {
    throw new SeaAuthClientError({
      code: "CLIENT_INVALID_BASE_URL",
      message: `Unsupported baseURL protocol "${parsed.protocol}". Only http: and https: are allowed.`,
      status: 0,
      retryable: false
    });
  }
  const normalizedPath = parsed.pathname.replace(/\/+$/, "");
  return `${parsed.origin}${normalizedPath}`;
}
function normalizeBasePath(basePath) {
  const raw = (basePath ?? DEFAULT_BASE_PATH).trim();
  if (raw === "" || raw === "/") {
    return "";
  }
  if (raw.includes("..") || raw.includes("://")) {
    throw new SeaAuthClientError({
      code: "CLIENT_INVALID_BASE_PATH",
      message: `Invalid basePath "${raw}". Must be a clean relative path without traversal segments.`,
      status: 0,
      retryable: false
    });
  }
  const withLeading = raw.startsWith("/") ? raw : `/${raw}`;
  return withLeading.replace(/\/+$/, "");
}
function appendHeaders(target, input) {
  if (!input) return;
  if (input instanceof Headers) {
    input.forEach((value, key) => target.set(key, value));
    return;
  }
  if (Array.isArray(input)) {
    for (const pair of input) {
      if (Array.isArray(pair) && pair.length >= 2) {
        target.set(String(pair[0]), String(pair[1]));
      }
    }
    return;
  }
  for (const [key, value] of Object.entries(input)) {
    if (typeof value === "string") {
      target.set(key, value);
    }
  }
}
async function resolveDefaultHeaders(headers) {
  if (typeof headers === "function") {
    return await headers();
  }
  return headers;
}
function createAbortSignal(timeoutMs, externalSignal) {
  const controller = new AbortController();
  let timedOut = false;
  let timer;
  const onExternalAbort = () => {
    controller.abort(externalSignal?.reason);
  };
  if (externalSignal) {
    if (externalSignal.aborted) {
      controller.abort(externalSignal.reason);
    } else {
      externalSignal.addEventListener("abort", onExternalAbort, { once: true });
    }
  }
  if (timeoutMs > 0 && Number.isFinite(timeoutMs)) {
    timer = setTimeout(() => {
      timedOut = true;
      controller.abort(new Error(`Request timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    if (typeof timer === "object" && timer !== null && "unref" in timer) {
      timer.unref?.();
    }
  }
  return {
    signal: controller.signal,
    didTimeout: () => timedOut,
    cleanup: () => {
      if (timer !== void 0) clearTimeout(timer);
      if (externalSignal) {
        externalSignal.removeEventListener("abort", onExternalAbort);
      }
    }
  };
}
function createFetchTransport(options = {}) {
  const baseURL = normalizeBaseUrl(options.baseURL);
  const basePath = normalizeBasePath(options.basePath);
  const defaultCredentials = options.credentials ?? "include";
  const defaultTimeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const defaultThrowOnError = options.throwOnError === true;
  const fetchImpl = options.fetch ?? globalThis.fetch;
  let memoryBearerToken = null;
  function buildUrl(relativePath, query) {
    const cleanRelative = relativePath.startsWith("/") ? relativePath : `/${relativePath}`;
    let fullUrl = `${baseURL}${basePath}${cleanRelative}`;
    if (query) {
      const params = new URLSearchParams();
      for (const [key, value] of Object.entries(query)) {
        if (value !== void 0) {
          params.set(key, String(value));
        }
      }
      const qs = params.toString();
      if (qs.length > 0) {
        fullUrl += (fullUrl.includes("?") ? "&" : "?") + qs;
      }
    }
    return fullUrl;
  }
  async function request(method, relativePath, body, callOptions = {}) {
    const shouldThrow = callOptions.throwOnError ?? defaultThrowOnError;
    const url = buildUrl(relativePath, callOptions.query);
    const credentials = callOptions.credentials ?? defaultCredentials;
    const timeoutMs = callOptions.timeoutMs ?? defaultTimeoutMs;
    if (typeof fetchImpl !== "function") {
      const error = new SeaAuthClientError({
        code: "CLIENT_FETCH_UNAVAILABLE",
        message: "No Fetch API implementation is available in this runtime. Pass `options.fetch`.",
        status: 0,
        retryable: false
      });
      if (shouldThrow) throw error;
      return { data: null, error, response: null };
    }
    const headers = new Headers();
    headers.set("accept", "application/json");
    headers.set("x-requested-with", "SeaAuthClient");
    const resolvedDefaults = await resolveDefaultHeaders(options.headers);
    appendHeaders(headers, resolvedDefaults);
    appendHeaders(headers, callOptions.headers);
    if (memoryBearerToken && !headers.has("authorization")) {
      headers.set("authorization", `Bearer ${memoryBearerToken}`);
    }
    let serializedBody;
    if (body !== void 0 && method !== "GET") {
      if (!headers.has("content-type")) {
        headers.set("content-type", "application/json");
      }
      serializedBody = JSON.stringify(body);
    }
    const ctx = {
      url,
      method,
      headers,
      credentials
    };
    if (options.onRequest) {
      await options.onRequest(ctx);
    }
    const abortState = createAbortSignal(timeoutMs, callOptions.signal);
    try {
      const init = {
        method,
        headers,
        credentials,
        signal: abortState.signal,
        ...serializedBody !== void 0 ? { body: serializedBody } : {}
      };
      const response = await fetchImpl(url, init);
      if (options.onResponse) {
        await options.onResponse(response, ctx);
      }
      const text = await response.text();
      let payload = null;
      if (text.trim().length > 0) {
        try {
          payload = JSON.parse(text);
        } catch (parseErr) {
          if (response.ok) {
            const error = new SeaAuthClientError({
              code: "CLIENT_INVALID_RESPONSE",
              message: "Server returned non-JSON response for an authentication endpoint.",
              status: response.status,
              retryable: false,
              cause: parseErr
            });
            if (options.onError) await options.onError(error, ctx);
            if (shouldThrow) throw error;
            return { data: null, error, response };
          }
          payload = { message: text.slice(0, 200) };
        }
      }
      if (!response.ok) {
        const error = parseServerErrorPayload(response.status, payload);
        if (options.onError) await options.onError(error, ctx);
        if (shouldThrow) throw error;
        return { data: null, error, response };
      }
      return {
        data: payload,
        error: null,
        response
      };
    } catch (err) {
      if (err instanceof SeaAuthClientError) {
        if (shouldThrow) throw err;
        return { data: null, error: err, response: null };
      }
      const error = abortState.didTimeout() ? new SeaAuthClientError({
        code: "CLIENT_REQUEST_TIMEOUT",
        message: `Authentication request timed out after ${timeoutMs}ms.`,
        status: 0,
        retryable: true,
        cause: err
      }) : new SeaAuthClientError({
        code: "CLIENT_NETWORK_ERROR",
        message: err instanceof Error ? err.message : "Network error during authentication request.",
        status: 0,
        retryable: true,
        cause: err
      });
      if (options.onError) await options.onError(error, ctx);
      if (shouldThrow) throw error;
      return { data: null, error, response: null };
    } finally {
      abortState.cleanup();
    }
  }
  return {
    request,
    buildUrl,
    setBearerToken(token) {
      memoryBearerToken = token && token.trim().length > 0 ? token.trim() : null;
    },
    getBearerToken() {
      return memoryBearerToken;
    }
  };
}

// src/client.ts
function createClientPlugin(plugin) {
  return plugin;
}
function unwrapResult(result) {
  if (result.error) {
    throw result.error;
  }
  return result.data;
}
function createAuthClient(options = {}) {
  const transport = createFetchTransport(options);
  let snapshot = {
    status: "idle",
    user: null,
    session: null,
    error: null,
    updatedAt: null
  };
  const listeners = /* @__PURE__ */ new Set();
  function emitSnapshot(next) {
    snapshot = Object.freeze(next);
    for (const listener of listeners) {
      try {
        listener(snapshot);
      } catch {
      }
    }
  }
  function updateSessionState(user, session, error = null) {
    emitSnapshot({
      status: user && session ? "authenticated" : "unauthenticated",
      user,
      session,
      error,
      updatedAt: Date.now()
    });
  }
  async function getSession(reqOptions) {
    if (snapshot.status === "idle") {
      emitSnapshot({ ...snapshot, status: "loading" });
    }
    const result = await transport.request("GET", "/session", void 0, reqOptions);
    if (result.error) {
      emitSnapshot({
        status: snapshot.user && snapshot.session ? "authenticated" : "unauthenticated",
        user: snapshot.user,
        session: snapshot.session,
        error: result.error,
        updatedAt: Date.now()
      });
    } else {
      updateSessionState(result.data.user, result.data.session, null);
    }
    return result;
  }
  const extRecord = {};
  if (options.plugins) {
    for (const plugin of options.plugins) {
      extRecord[plugin.id] = plugin.create(transport);
    }
  }
  return {
    $fetch: transport.request,
    buildUrl: transport.buildUrl,
    setBearerToken: transport.setBearerToken,
    getBearerToken: transport.getBearerToken,
    session: {
      getSnapshot: () => snapshot,
      subscribe: (listener) => {
        listeners.add(listener);
        return () => {
          listeners.delete(listener);
        };
      },
      refresh: (reqOptions) => getSession(reqOptions)
    },
    health: (reqOptions) => transport.request("GET", "/health", void 0, reqOptions),
    signUp: async (input, reqOptions) => {
      const result = await transport.request("POST", "/sign-up", input, reqOptions);
      if (!result.error) {
        updateSessionState(result.data.user, result.data.session, null);
      }
      return result;
    },
    signIn: async (input, reqOptions) => {
      const result = await transport.request("POST", "/sign-in", input, reqOptions);
      if (!result.error) {
        updateSessionState(result.data.user, result.data.session, null);
      }
      return result;
    },
    signOut: async (reqOptions) => {
      const result = await transport.request("POST", "/sign-out", {}, reqOptions);
      if (!result.error) {
        transport.setBearerToken(null);
        updateSessionState(null, null, null);
      }
      return result;
    },
    getSession,
    refreshSession: async (input, reqOptions) => {
      const result = await transport.request(
        "POST",
        "/session/refresh",
        input ?? {},
        reqOptions
      );
      if (!result.error) {
        updateSessionState(result.data.user, result.data.session, null);
      }
      return result;
    },
    listSessions: (reqOptions) => transport.request("GET", "/sessions", void 0, reqOptions),
    revokeSession: (sessionId, reqOptions) => transport.request(
      "DELETE",
      `/sessions/${encodeURIComponent(sessionId)}`,
      void 0,
      reqOptions
    ),
    revokeAllSessions: (input, reqOptions) => transport.request(
      "POST",
      "/sessions/revoke-all",
      input ?? {},
      reqOptions
    ),
    updateAccount: async (input, reqOptions) => {
      const result = await transport.request(
        "PATCH",
        "/account",
        input,
        reqOptions
      );
      if (!result.error && snapshot.session) {
        updateSessionState(result.data.user, snapshot.session, null);
      }
      return result;
    },
    deleteAccount: async (input, reqOptions) => {
      const result = await transport.request(
        "POST",
        "/account/delete",
        input,
        reqOptions
      );
      if (!result.error && result.data.deleted) {
        transport.setBearerToken(null);
        updateSessionState(null, null, null);
      }
      return result;
    },
    changePassword: async (input, reqOptions) => {
      const result = await transport.request(
        "POST",
        "/password/change",
        input,
        reqOptions
      );
      if (!result.error && snapshot.user) {
        updateSessionState(snapshot.user, result.data.session, null);
      }
      return result;
    },
    forgotPassword: (input, reqOptions) => transport.request(
      "POST",
      "/password/forgot",
      input,
      reqOptions
    ),
    resetPassword: (input, reqOptions) => transport.request(
      "POST",
      "/password/reset",
      input,
      reqOptions
    ),
    requestEmailVerification: (input, reqOptions) => transport.request(
      "POST",
      "/email/verify/request",
      input ?? {},
      reqOptions
    ),
    verifyEmail: async (input, reqOptions) => {
      const result = await transport.request(
        "POST",
        "/email/verify",
        input,
        reqOptions
      );
      if (!result.error && snapshot.session) {
        updateSessionState(result.data.user, snapshot.session, null);
      }
      return result;
    },
    oauth: {
      getAuthorizationUrl: (provider, params) => transport.buildUrl(
        `/oauth/${encodeURIComponent(provider.trim().toLowerCase())}/authorize`,
        params?.redirectTo !== void 0 ? { redirectTo: params.redirectTo } : void 0
      )
    },
    magicLink: {
      request: (input, reqOptions) => transport.request("POST", "/magic-link/request", input, reqOptions),
      verify: async (input, reqOptions) => {
        const result = await transport.request(
          "POST",
          "/magic-link/verify",
          input,
          reqOptions
        );
        if (!result.error) {
          updateSessionState(result.data.user, result.data.session, null);
        }
        return result;
      }
    },
    otp: {
      sendEmail: (input, reqOptions) => transport.request("POST", "/otp/email/send", input, reqOptions),
      verifyEmail: (input, reqOptions) => transport.request("POST", "/otp/email/verify", input, reqOptions),
      sendPhone: (input, reqOptions) => transport.request("POST", "/otp/phone/send", input, reqOptions),
      verifyPhone: (input, reqOptions) => transport.request("POST", "/otp/phone/verify", input, reqOptions)
    },
    twoFactor: {
      setup: (reqOptions) => transport.request("POST", "/two-factor/setup", {}, reqOptions),
      verifySetup: (input, reqOptions) => transport.request(
        "POST",
        "/two-factor/verify-setup",
        input,
        reqOptions
      ),
      verify: (input, reqOptions) => transport.request("POST", "/two-factor/verify", input, reqOptions),
      disable: (input, reqOptions) => transport.request("POST", "/two-factor/disable", input, reqOptions)
    },
    passkey: {
      getRegistrationOptions: (reqOptions) => transport.request(
        "POST",
        "/passkey/register/options",
        {},
        reqOptions
      ),
      verifyRegistration: (input, reqOptions) => transport.request(
        "POST",
        "/passkey/register/verify",
        input,
        reqOptions
      ),
      getAuthenticationOptions: (input, reqOptions) => transport.request(
        "POST",
        "/passkey/authenticate/options",
        input ?? {},
        reqOptions
      ),
      verifyAuthentication: (input, reqOptions) => transport.request(
        "POST",
        "/passkey/authenticate/verify",
        input,
        reqOptions
      ),
      list: (reqOptions) => transport.request(
        "GET",
        "/passkey/list",
        void 0,
        reqOptions
      )
    },
    rbac: {
      listOrganizations: (reqOptions) => transport.request(
        "GET",
        "/rbac/organizations",
        void 0,
        reqOptions
      ),
      createOrganization: (input, reqOptions) => transport.request("POST", "/rbac/organizations", input, reqOptions),
      check: (input, reqOptions) => transport.request(
        "POST",
        "/rbac/check",
        input,
        reqOptions
      ),
      addMember: (input, reqOptions) => transport.request(
        "POST",
        "/rbac/organizations/members",
        input,
        reqOptions
      ),
      acceptInvitation: (input, reqOptions) => transport.request(
        "POST",
        "/rbac/invitations/accept",
        input,
        reqOptions
      )
    },
    ext: Object.freeze(extRecord)
  };
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  SeaAuthClientError,
  createAuthClient,
  createClientPlugin,
  createFetchTransport,
  isSeaAuthClientError,
  normalizeBasePath,
  normalizeBaseUrl,
  parseServerErrorPayload,
  unwrapResult
});
//# sourceMappingURL=index.cjs.map
