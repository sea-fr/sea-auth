// src/index.ts
import {
  createAuthHandler,
  resolveRequestAuth
} from "@sea-auth/http";
import {
  parseCookies,
  readHeader,
  validateRedirectUrl
} from "sea-auth";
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
  const handler = createAuthHandler(auth, options);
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
  return resolveRequestAuth(auth, resolvedHeaders, {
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
    const safeLocation = validateRedirectUrl(options.redirectTo, auth.config.trustedOrigins);
    if (options.redirect) {
      options.redirect(safeLocation);
    }
    throw new NextAuthRedirectError(safeLocation);
  }
  throw new NextAuthUnauthorizedError();
}
function hasSessionCookie(requestOrHeaders, cookieName = "sea_auth_session") {
  const headers = requestOrHeaders instanceof Request ? requestOrHeaders.headers : requestOrHeaders;
  const rawCookie = readHeader(headers, "cookie");
  if (!rawCookie) return false;
  const parsed = parseCookies(rawCookie);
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
export {
  NextAuthRedirectError,
  NextAuthUnauthorizedError,
  createNextRouteHandler,
  getServerSession,
  hasSessionCookie,
  requireServerSession
};
//# sourceMappingURL=index.mjs.map
