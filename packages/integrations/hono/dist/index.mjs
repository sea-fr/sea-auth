// src/index.ts
import {
  appendSetCookieToResponse,
  createAuthHandler,
  resolveRequestAuth
} from "@sea-auth/http";
import { validateRedirectUrl } from "sea-auth";
function createHonoAuthMiddleware(auth, options) {
  return async function seaAuthHonoMiddleware(c, next) {
    const resolved = await resolveRequestAuth(auth, c.req.raw.headers, {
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
          c.res = appendSetCookieToResponse(c.res, resolved.setCookie);
        }
      }
    }
  };
}
function createHonoAuthHandler(auth, options = {}) {
  const handler = createAuthHandler(auth, options);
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
      const safeLocation = validateRedirectUrl(options.redirectTo, trustedOrigins);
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
export {
  createHonoAuthHandler,
  createHonoAuthMiddleware,
  requireHonoAuth
};
//# sourceMappingURL=index.mjs.map
