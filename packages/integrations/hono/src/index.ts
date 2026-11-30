import {
  appendSetCookieToResponse,
  createAuthHandler,
  resolveRequestAuth,
  type AnySeaAuthEngine,
  type AuthHandlerOptions,
  type SeaAuthLocalsContext,
} from '@sea-auth/http';
import { validateRedirectUrl, type PublicSession, type PublicUser } from 'sea-auth';

export interface SeaAuthHonoVariables {
  seaAuth: SeaAuthLocalsContext;
  session: PublicSession | null;
  user: PublicUser | null;
}

export interface HonoContextLike {
  readonly req: {
    readonly raw: Request;
  };
  res?: Response;
  get(key: 'seaAuth'): SeaAuthLocalsContext | undefined;
  get(key: 'session'): PublicSession | null | undefined;
  get(key: 'user'): PublicUser | null | undefined;
  get(key: string): unknown;
  set(key: string, value: unknown): void;
  header(name: string, value: string, options?: { append?: boolean }): void;
  json(data: unknown, status?: number, headers?: Record<string, string>): Response;
  redirect(location: string, status?: number): Response;
}

export type HonoNext = () => Promise<void>;
export type HonoMiddlewareHandler = (c: HonoContextLike, next: HonoNext) => Promise<Response | void>;
export type HonoRouteHandler = (c: HonoContextLike) => Promise<Response>;

/**
 * Hono middleware resolving the verified Sea Auth session onto `c.get('seaAuth')`,
 * `c.get('session')`, and `c.get('user')`, and forwarding sliding-session `Set-Cookie` headers.
 */
export function createHonoAuthMiddleware(
  auth: AnySeaAuthEngine,
  options?: { readonly trustProxy?: boolean }
): HonoMiddlewareHandler {
  return async function seaAuthHonoMiddleware(c, next) {
    const resolved = await resolveRequestAuth(auth, c.req.raw.headers, {
      ...(options?.trustProxy !== undefined ? { trustProxy: options.trustProxy } : {}),
    });

    const locals: SeaAuthLocalsContext = {
      auth,
      session: resolved.session,
      user: resolved.user,
    };

    c.set('seaAuth', locals);
    c.set('session', resolved.session);
    c.set('user', resolved.user);

    await next();

    if (resolved.setCookie) {
      if (typeof c.header === 'function') {
        c.header('Set-Cookie', resolved.setCookie, { append: true });
      }
      if (c.res) {
        const existing = c.res.headers.get('set-cookie');
        if (!existing || !existing.includes(resolved.setCookie)) {
          c.res = appendSetCookieToResponse(c.res, resolved.setCookie);
        }
      }
    }
  };
}

/**
 * Hono route handler mounting all Sea Auth REST & plugin endpoints directly via Web Standard `Request`/`Response`.
 */
export function createHonoAuthHandler(
  auth: AnySeaAuthEngine,
  options: AuthHandlerOptions = {}
): HonoRouteHandler {
  const handler = createAuthHandler(auth, options);
  return async function seaAuthHonoRouteHandler(c) {
    return handler(c.req.raw);
  };
}

export interface RequireHonoAuthOptions {
  /** Optional relative path or trusted origin for browser redirect instead of 401 JSON. */
  readonly redirectTo?: string;
}

/**
 * Hono route guard requiring an authenticated session populated by `createHonoAuthMiddleware`.
 */
export function requireHonoAuth(options: RequireHonoAuthOptions = {}): HonoMiddlewareHandler {
  return async function seaAuthRequireHono(c, next) {
    const seaAuth = c.get('seaAuth');
    if (seaAuth?.session && seaAuth.user) {
      await next();
      return;
    }

    if (options.redirectTo !== undefined) {
      const trustedOrigins = seaAuth?.auth.config.trustedOrigins ?? [];
      const safeLocation = validateRedirectUrl(options.redirectTo, trustedOrigins);
      return c.redirect(safeLocation, 302);
    }

    return c.json(
      {
        error: {
          code: 'AUTH_UNAUTHORIZED',
          message: 'Authentication is required.',
        },
      },
      401,
      { 'cache-control': 'no-store' }
    );
  };
}
