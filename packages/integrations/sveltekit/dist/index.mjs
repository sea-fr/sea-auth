// src/index.ts
import {
  appendSetCookieToResponse,
  createAuthHandler,
  isAuthBasePath,
  resolveRequestAuth
} from "@sea-auth/http";
import { validateRedirectUrl } from "sea-auth";
var SvelteKitAuthHttpError = class extends Error {
  status;
  body;
  constructor(status, code, message) {
    super(message);
    this.name = "SvelteKitAuthHttpError";
    this.status = status;
    this.body = { message, code };
  }
};
var SvelteKitAuthRedirect = class extends Error {
  status;
  location;
  constructor(status, location) {
    super(`Redirect ${status} -> ${location}`);
    this.name = "SvelteKitAuthRedirect";
    this.status = status;
    this.location = location;
  }
};
function safeClientAddress(event) {
  if (typeof event.getClientAddress !== "function") return void 0;
  try {
    return event.getClientAddress();
  } catch {
    return void 0;
  }
}
function createSvelteKitHandle(auth, options = {}) {
  const authHandler = createAuthHandler(auth, options);
  const mountRoutes = options.mountRoutes !== false;
  return async function seaAuthSvelteKitHandle({ event, resolve }) {
    const clientIp = safeClientAddress(event);
    if (mountRoutes && isAuthBasePath(event.url.pathname, auth.config.basePath)) {
      return authHandler(event.request, {
        ...clientIp !== void 0 ? { ipAddress: clientIp } : {}
      });
    }
    const resolved = await resolveRequestAuth(auth, event.request.headers, {
      ...clientIp !== void 0 ? { ipAddress: clientIp } : {},
      ...options.trustProxy !== void 0 ? { trustProxy: options.trustProxy } : {}
    });
    event.locals.auth = auth;
    event.locals.session = resolved.session;
    event.locals.user = resolved.user;
    const response = await resolve(event);
    if (resolved.setCookie) {
      return appendSetCookieToResponse(response, resolved.setCookie);
    }
    return response;
  };
}
function createSvelteKitAuthEndpoint(auth, options = {}) {
  const authHandler = createAuthHandler(auth, options);
  const handleEvent = async (event) => {
    const clientIp = safeClientAddress(event);
    return authHandler(event.request, {
      ...clientIp !== void 0 ? { ipAddress: clientIp } : {}
    });
  };
  return {
    GET: handleEvent,
    POST: handleEvent,
    PUT: handleEvent,
    PATCH: handleEvent,
    DELETE: handleEvent
  };
}
function requireSvelteKitSession(event, options = {}) {
  const session = event.locals.session ?? null;
  const user = event.locals.user ?? null;
  if (session && user) {
    return { session, user };
  }
  if (options.redirectTo !== void 0) {
    const trustedOrigins = event.locals.auth?.config.trustedOrigins ?? [];
    const safeLocation = validateRedirectUrl(options.redirectTo, trustedOrigins);
    if (options.redirect) {
      options.redirect(302, safeLocation);
    }
    throw new SvelteKitAuthRedirect(302, safeLocation);
  }
  if (options.error) {
    options.error(401, { message: "Authentication is required.", code: "AUTH_UNAUTHORIZED" });
  }
  throw new SvelteKitAuthHttpError(401, "AUTH_UNAUTHORIZED", "Authentication is required.");
}
export {
  SvelteKitAuthHttpError,
  SvelteKitAuthRedirect,
  createSvelteKitAuthEndpoint,
  createSvelteKitHandle,
  requireSvelteKitSession
};
//# sourceMappingURL=index.mjs.map
