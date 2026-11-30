// src/index.ts
import {
  createAuthHandler,
  createNodeAuthHandler,
  resolveRequestAuth
} from "@sea-auth/http";
import { validateRedirectUrl } from "sea-auth";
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
  const webHandler = createAuthHandler(auth, options);
  const nodeHandler = createNodeAuthHandler(auth, options);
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
    const resolved = await resolveRequestAuth(auth, headers, {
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
    const safeLocation = validateRedirectUrl(options.redirectTo, trustedOrigins);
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
export {
  NuxtAuthHttpError,
  NuxtAuthRedirectError,
  createNuxtAuthHandler,
  createNuxtAuthMiddleware,
  getNuxtSession,
  requireNuxtSession
};
//# sourceMappingURL=index.mjs.map
