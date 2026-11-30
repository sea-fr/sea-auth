import {
  createAuthHandler,
  resolveRequestAuth,
  type AnySeaAuthEngine,
  type AuthHandlerOptions,
  type SeaAuthLocalsContext,
} from '@sea-auth/http';
import { validateRedirectUrl, type PublicSession, type PublicUser } from 'sea-auth';

export interface ElysiaSetLike {
  headers: Record<string, string | string[] | number | undefined>;
  status?: number | string;
}

export interface ElysiaContextLike {
  readonly request: Request;
  readonly set: ElysiaSetLike;
  readonly seaAuth?: SeaAuthLocalsContext;
  readonly session?: PublicSession | null;
  readonly user?: PublicUser | null;
}

export interface ElysiaDerivedAuth {
  readonly seaAuth: SeaAuthLocalsContext;
  readonly session: PublicSession | null;
  readonly user: PublicUser | null;
}

/**
 * Elysia route handler for `.all('/api/auth/*', createElysiaAuthHandler(auth))`
 * and `.all('/api/auth', createElysiaAuthHandler(auth))`.
 */
export function createElysiaAuthHandler(
  auth: AnySeaAuthEngine,
  options: AuthHandlerOptions = {}
): (context: { readonly request: Request }) => Promise<Response> {
  const handler = createAuthHandler(auth, options);
  return async function seaAuthElysiaHandler({ request }) {
    return handler(request);
  };
}

/**
 * Elysia `.derive()` resolver attaching verified `{ seaAuth, session, user }` onto request context
 * and forwarding sliding-session `Set-Cookie` headers onto `set.headers`.
 */
export function createElysiaAuthDerive(
  auth: AnySeaAuthEngine,
  options?: { readonly trustProxy?: boolean }
): (context: { readonly request: Request; readonly set: ElysiaSetLike }) => Promise<ElysiaDerivedAuth> {
  return async function seaAuthElysiaDerive({ request, set }) {
    const resolved = await resolveRequestAuth(auth, request.headers, {
      ...(options?.trustProxy !== undefined ? { trustProxy: options.trustProxy } : {}),
    });

    if (resolved.setCookie) {
      const existing = set.headers['set-cookie'];
      if (!existing) {
        set.headers['set-cookie'] = resolved.setCookie;
      } else if (Array.isArray(existing)) {
        set.headers['set-cookie'] = [...existing, resolved.setCookie];
      } else {
        set.headers['set-cookie'] = [String(existing), resolved.setCookie];
      }
    }

    const seaAuth: SeaAuthLocalsContext = {
      auth,
      session: resolved.session,
      user: resolved.user,
    };

    return {
      seaAuth,
      session: resolved.session,
      user: resolved.user,
    };
  };
}

export interface RequireElysiaAuthOptions {
  /** Optional relative path or trusted origin for browser redirect instead of 401 JSON. */
  readonly redirectTo?: string;
}

/**
 * Elysia `beforeHandle` guard returning a 401 JSON `Response` (or validated 302 redirect)
 * when the derived session is absent.
 */
export function requireElysiaAuth(
  options: RequireElysiaAuthOptions = {}
): (context: ElysiaContextLike) => Response | undefined {
  return function seaAuthRequireElysia(context) {
    if (context.seaAuth?.session && context.seaAuth.user) {
      return undefined;
    }

    if (options.redirectTo !== undefined) {
      const trustedOrigins = context.seaAuth?.auth.config.trustedOrigins ?? [];
      const safeLocation = validateRedirectUrl(options.redirectTo, trustedOrigins);
      return new Response(null, {
        status: 302,
        headers: {
          location: safeLocation,
          'cache-control': 'no-store',
        },
      });
    }

    return new Response(
      JSON.stringify({
        error: {
          code: 'AUTH_UNAUTHORIZED',
          message: 'Authentication is required.',
        },
      }),
      {
        status: 401,
        headers: {
          'content-type': 'application/json; charset=utf-8',
          'cache-control': 'no-store',
        },
      }
    );
  };
}

/**
 * Convenience bundle pairing `basePath`, `handler`, `derive`, and `requireAuth` for Elysia apps.
 */
export function createElysiaAuthPlugin(
  auth: AnySeaAuthEngine,
  options: AuthHandlerOptions = {}
) {
  return {
    basePath: auth.config.basePath,
    handler: createElysiaAuthHandler(auth, options),
    derive: createElysiaAuthDerive(
      auth,
      options.trustProxy !== undefined ? { trustProxy: options.trustProxy } : undefined
    ),
    requireAuth: requireElysiaAuth,
  };
}
