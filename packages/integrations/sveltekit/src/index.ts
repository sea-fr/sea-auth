import {
  appendSetCookieToResponse,
  createAuthHandler,
  isAuthBasePath,
  resolveRequestAuth,
  type AnySeaAuthEngine,
  type AuthHandlerOptions,
} from '@sea-auth/http';
import { validateRedirectUrl, type PublicSession, type PublicUser } from 'sea-auth';

export interface SvelteKitAppLocals extends Record<string, unknown> {
  auth?: AnySeaAuthEngine;
  session?: PublicSession | null;
  user?: PublicUser | null;
}

export interface SvelteKitRequestEventLike {
  readonly request: Request;
  readonly url: URL;
  readonly locals: SvelteKitAppLocals;
  getClientAddress?(): string;
}

export type SvelteKitHandle = (input: {
  event: SvelteKitRequestEventLike;
  resolve: (event: SvelteKitRequestEventLike) => Response | Promise<Response>;
}) => Response | Promise<Response>;

export interface SvelteKitHandleOptions extends AuthHandlerOptions {
  /**
   * Automatically intercept & serve Sea Auth REST/plugin endpoints matching `auth.config.basePath`.
   * Default: `true`.
   */
  readonly mountRoutes?: boolean;
}

export class SvelteKitAuthHttpError extends Error {
  readonly status: number;
  readonly body: { readonly message: string; readonly code: string };

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = 'SvelteKitAuthHttpError';
    this.status = status;
    this.body = { message, code };
  }
}

export class SvelteKitAuthRedirect extends Error {
  readonly status: number;
  readonly location: string;

  constructor(status: number, location: string) {
    super(`Redirect ${status} -> ${location}`);
    this.name = 'SvelteKitAuthRedirect';
    this.status = status;
    this.location = location;
  }
}

function safeClientAddress(event: SvelteKitRequestEventLike): string | undefined {
  if (typeof event.getClientAddress !== 'function') return undefined;
  try {
    return event.getClientAddress();
  } catch {
    return undefined;
  }
}

/**
 * Creates a native SvelteKit `Handle` composable with `sequence()` from `@sveltejs/kit/hooks`.
 *
 * - Populates `event.locals.auth`, `event.locals.session`, and `event.locals.user` on every request.
 * - Automatically intercepts `auth.config.basePath` endpoints (unless `mountRoutes: false`).
 * - Appends sliding-session `Set-Cookie` headers onto responses transparently.
 */
export function createSvelteKitHandle(
  auth: AnySeaAuthEngine,
  options: SvelteKitHandleOptions = {}
): SvelteKitHandle {
  const authHandler = createAuthHandler(auth, options);
  const mountRoutes = options.mountRoutes !== false;

  return async function seaAuthSvelteKitHandle({ event, resolve }) {
    const clientIp = safeClientAddress(event);

    if (mountRoutes && isAuthBasePath(event.url.pathname, auth.config.basePath)) {
      return authHandler(event.request, {
        ...(clientIp !== undefined ? { ipAddress: clientIp } : {}),
      });
    }

    const resolved = await resolveRequestAuth(auth, event.request.headers, {
      ...(clientIp !== undefined ? { ipAddress: clientIp } : {}),
      ...(options.trustProxy !== undefined ? { trustProxy: options.trustProxy } : {}),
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

export interface SvelteKitEndpointHandlers {
  readonly GET: (event: SvelteKitRequestEventLike) => Promise<Response>;
  readonly POST: (event: SvelteKitRequestEventLike) => Promise<Response>;
  readonly PUT: (event: SvelteKitRequestEventLike) => Promise<Response>;
  readonly PATCH: (event: SvelteKitRequestEventLike) => Promise<Response>;
  readonly DELETE: (event: SvelteKitRequestEventLike) => Promise<Response>;
}

/**
 * Creates explicit SvelteKit `+server.ts` handlers for `src/routes/api/auth/[...path]/+server.ts`
 * when `mountRoutes: false` is preferred in `hooks.server.ts`.
 */
export function createSvelteKitAuthEndpoint(
  auth: AnySeaAuthEngine,
  options: AuthHandlerOptions = {}
): SvelteKitEndpointHandlers {
  const authHandler = createAuthHandler(auth, options);
  const handleEvent = async (event: SvelteKitRequestEventLike): Promise<Response> => {
    const clientIp = safeClientAddress(event);
    return authHandler(event.request, {
      ...(clientIp !== undefined ? { ipAddress: clientIp } : {}),
    });
  };

  return {
    GET: handleEvent,
    POST: handleEvent,
    PUT: handleEvent,
    PATCH: handleEvent,
    DELETE: handleEvent,
  };
}

export interface RequireSvelteKitSessionOptions {
  readonly redirectTo?: string;
  /** Optional `redirect` imported from `@sveltejs/kit`. */
  readonly redirect?: (status: 302 | 303 | 307, location: string) => never;
  /** Optional `error` imported from `@sveltejs/kit`. */
  readonly error?: (status: number, body: { message: string; code?: string }) => never;
}

/**
 * Enforces an authenticated Sea Auth session inside SvelteKit `load` functions, form actions, or endpoints.
 */
export function requireSvelteKitSession(
  event: Pick<SvelteKitRequestEventLike, 'locals'>,
  options: RequireSvelteKitSessionOptions = {}
): { readonly session: PublicSession; readonly user: PublicUser } {
  const session = event.locals.session ?? null;
  const user = event.locals.user ?? null;

  if (session && user) {
    return { session, user };
  }

  if (options.redirectTo !== undefined) {
    const trustedOrigins = event.locals.auth?.config.trustedOrigins ?? [];
    const safeLocation = validateRedirectUrl(options.redirectTo, trustedOrigins);
    if (options.redirect) {
      options.redirect(302, safeLocation);
    }
    throw new SvelteKitAuthRedirect(302, safeLocation);
  }

  if (options.error) {
    options.error(401, { message: 'Authentication is required.', code: 'AUTH_UNAUTHORIZED' });
  }
  throw new SvelteKitAuthHttpError(401, 'AUTH_UNAUTHORIZED', 'Authentication is required.');
}
