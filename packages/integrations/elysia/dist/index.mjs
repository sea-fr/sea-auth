// src/index.ts
import {
  createAuthHandler,
  resolveRequestAuth
} from "@sea-auth/http";
import { validateRedirectUrl } from "sea-auth";
function createElysiaAuthHandler(auth, options = {}) {
  const handler = createAuthHandler(auth, options);
  return async function seaAuthElysiaHandler({ request }) {
    return handler(request);
  };
}
function createElysiaAuthDerive(auth, options) {
  return async function seaAuthElysiaDerive({ request, set }) {
    const resolved = await resolveRequestAuth(auth, request.headers, {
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
      const safeLocation = validateRedirectUrl(options.redirectTo, trustedOrigins);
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
export {
  createElysiaAuthDerive,
  createElysiaAuthHandler,
  createElysiaAuthPlugin,
  requireElysiaAuth
};
//# sourceMappingURL=index.mjs.map
