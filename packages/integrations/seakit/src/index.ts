import {
  appendSetCookieToResponse,
  createAuthHandler,
  isAuthBasePath,
  resolveRequestAuth,
  type AnySeaAuthEngine,
  type AuthHandlerOptions,
  type SeaAuthLocalsContext,
} from '@sea-auth/http';
import {
  validateRedirectUrl,
  type PublicSession,
  type PublicUser,
} from 'sea-auth';

/**
 * Structural Seakit `Cookies` contract audited directly from `@sea/server/kit` (`budhijokos/sea`).
 */
export interface SeakitCookies {
  get(name: string): string | undefined;
  getAll(): Array<{ name: string; value: string }>;
  set(
    name: string,
    value: string,
    opts?: {
      path?: string;
      domain?: string;
      maxAge?: number;
      expires?: Date;
      httpOnly?: boolean;
      secure?: boolean;
      sameSite?: 'strict' | 'lax' | 'none' | boolean;
      partitioned?: boolean;
      priority?: 'low' | 'medium' | 'high';
    }
  ): void;
  delete(name: string, opts?: { path?: string; domain?: string }): void;
  serialize?(name: string, value: string, opts?: Record<string, unknown>): string;
}

/**
 * Extensible Seakit `AppLocals` contract augmented with verified Sea Auth context.
 */
export interface SeakitAppLocals {
  session?: PublicSession | null;
  user?: PublicUser | null;
  auth?: SeaAuthLocalsContext;
  [key: string]: unknown;
}

/**
 * Structural Seakit `RequestEvent` contract audited from `@sea/kit` & `@sea/server/kit`.
 */
export interface SeakitRequestEvent<
  TParams extends Record<string, string> = Record<string, string>,
  TRouteId extends string | null = string | null,
> {
  readonly request: Request;
  readonly url: URL;
  readonly params: TParams;
  readonly route: { readonly id: TRouteId };
  readonly locals: SeakitAppLocals;
  readonly cookies: SeakitCookies;
  readonly fetch: typeof fetch;
  getClientAddress(): string;
  readonly platform?: unknown;
  readonly isDataRequest?: boolean;
  setHeaders?(headers: Record<string, string>): void;
}

export type SeakitHandle = (input: {
  event: SeakitRequestEvent;
  resolve: (event: SeakitRequestEvent) => Response | Promise<Response>;
}) => Response | Promise<Response>;

export type SeakitEndpointHandler = (event: SeakitRequestEvent) => Promise<Response>;

export interface SeakitServerRouteModule {
  readonly GET: SeakitEndpointHandler;
  readonly POST: SeakitEndpointHandler;
  readonly PUT: SeakitEndpointHandler;
  readonly PATCH: SeakitEndpointHandler;
  readonly DELETE: SeakitEndpointHandler;
  readonly OPTIONS: SeakitEndpointHandler;
}

export interface SeakitHttpErrorLike {
  readonly status: number;
  readonly body: { readonly message: string; readonly code?: string };
}

export interface SeakitRedirectLike {
  readonly status: 300 | 301 | 302 | 303 | 307 | 308;
  readonly location: string;
}

export interface SeakitActionFailureLike<TData = Record<string, unknown>> {
  readonly status: number;
  readonly data: TData;
}

export interface SeakitHandleOptions extends AuthHandlerOptions {
  /**
   * When `true` (default), `createSeaAuthHandle` intercepts requests under `auth.config.basePath`
   * directly inside `hooks.server.ts`. Set to `false` if mounting `createSeaAuthEndpoint()` on a
   * dedicated `/api/auth/[...all]/+server.ts` route instead.
   */
  readonly handleAuthRoutes?: boolean;
}

export interface RequireSessionOptions {
  /** Relative path or trusted origin to redirect to in SSR `load` functions (triggers Seakit `Redirect`). */
  readonly redirectTo?: string;
  /** Optional Seakit `redirect` helper from `@sea/kit` / `@sea/server/kit`. */
  readonly redirect?: (status: 302 | 303 | 307, location: string) => never;
  /** Optional Seakit `error` helper from `@sea/kit` / `@sea/server/kit`. */
  readonly error?: (status: number, body: string | { message: string; code?: string }) => never;
}

export interface RequirePermissionOptions {
  /** When `true`, returns a Seakit `ActionFailure` (`{ status: 403, data }`) instead of throwing `HttpError`. */
  readonly asActionFailure?: boolean;
  /** Optional Seakit `error` helper from `@sea/kit` / `@sea/server/kit`. */
  readonly error?: (status: number, body: string | { message: string; code?: string }) => never;
  /** Optional Seakit `fail` helper from `@sea/kit` / `@sea/server/kit`. */
  readonly fail?: <T>(status: number, data: T) => SeakitActionFailureLike<T>;
  /** Custom permission evaluator; defaults to checking `user.metadata.permissions` / `user.metadata.roles`. */
  readonly check?: (
    user: PublicUser,
    session: PublicSession,
    permission: string
  ) => boolean | Promise<boolean>;
}

/**
 * Default Seakit-compatible `HttpError` shape recognized by `createSeaHandler()`.
 */
export class SeakitAuthHttpError extends Error implements SeakitHttpErrorLike {
  public readonly status: number;
  public readonly body: { readonly message: string; readonly code?: string };

  public constructor(status: number, message: string, code?: string) {
    super(message);
    this.name = 'HttpError';
    this.status = status;
    this.body = code !== undefined ? { message, code } : { message };
  }
}

/**
 * Default Seakit-compatible `Redirect` shape recognized by `createSeaHandler()`.
 */
export class SeakitAuthRedirect implements SeakitRedirectLike {
  public readonly status: 302 | 303 | 307;
  public readonly location: string;

  public constructor(status: 302 | 303 | 307, location: string) {
    this.status = status;
    this.location = location;
  }
}

function getSafeClientAddress(event: SeakitRequestEvent): string | undefined {
  try {
    return event.getClientAddress();
  } catch {
    return undefined;
  }
}

/**
 * Creates a native Seakit `Handle` composable with `sequence()` in `hooks.server.ts`.
 * Resolves the verified session onto `event.locals.session`, `event.locals.user`, and `event.locals.auth`,
 * handles sliding session cookie refresh, and optionally serves `auth.config.basePath` endpoints.
 */
export function createSeaAuthHandle(
  auth: AnySeaAuthEngine,
  options: SeakitHandleOptions = {}
): SeakitHandle {
  const handleAuthRoutes = options.handleAuthRoutes !== false;
  const authHandler = createAuthHandler(auth, options);

  return async function seaAuthSeakitHandle({ event, resolve }) {
    const clientIp = getSafeClientAddress(event);

    if (handleAuthRoutes && isAuthBasePath(event.url.pathname, auth.config.basePath)) {
      return authHandler(event.request, {
        ...(clientIp !== undefined ? { ipAddress: clientIp } : {}),
      });
    }

    // Prefer native Seakit event.cookies if cookie header is absent (e.g., SSR subrequests)
    const headers = new Headers(event.request.headers);
    if (!headers.has('cookie')) {
      const cookieVal = event.cookies.get(auth.config.cookie.name);
      if (cookieVal) {
        headers.set('cookie', `${auth.config.cookie.name}=${encodeURIComponent(cookieVal)}`);
      }
    }

    const resolved = await resolveRequestAuth(auth, headers, {
      ...(clientIp !== undefined ? { ipAddress: clientIp } : {}),
      ...(options.trustProxy !== undefined ? { trustProxy: options.trustProxy } : {}),
    });

    event.locals.session = resolved.session;
    event.locals.user = resolved.user;
    event.locals.auth = {
      auth,
      session: resolved.session,
      user: resolved.user,
    };

    const response = await resolve(event);
    if (resolved.setCookie) {
      return appendSetCookieToResponse(response, resolved.setCookie);
    }
    return response;
  };
}

/**
 * Creates a native Seakit `ServerRouteModule` (`{ GET, POST, PUT, PATCH, DELETE, OPTIONS }`)
 * for mounting on `/api/auth/[...all]/+server.ts`.
 */
export function createSeaAuthEndpoint(
  auth: AnySeaAuthEngine,
  options: AuthHandlerOptions = {}
): SeakitServerRouteModule {
  const authHandler = createAuthHandler(auth, options);

  const dispatch: SeakitEndpointHandler = (event) => {
    const clientIp = getSafeClientAddress(event);
    return authHandler(event.request, {
      ...(clientIp !== undefined ? { ipAddress: clientIp } : {}),
    });
  };

  return {
    GET: dispatch,
    POST: dispatch,
    PUT: dispatch,
    PATCH: dispatch,
    DELETE: dispatch,
    OPTIONS: dispatch,
  };
}

/**
 * Enforces an authenticated session inside Seakit `load`, `actions`, or `+server.ts` endpoints.
 * Throws a Seakit `Redirect` when `redirectTo` is specified (validated against open-redirect),
 * or a Seakit `HttpError(401)` otherwise.
 */
export function requireSession(
  event: SeakitRequestEvent,
  options: RequireSessionOptions = {}
): { readonly session: PublicSession; readonly user: PublicUser } {
  const session = event.locals.session ?? event.locals.auth?.session ?? null;
  const user = event.locals.user ?? event.locals.auth?.user ?? null;

  if (session && user) {
    return { session, user };
  }

  if (options.redirectTo !== undefined) {
    const trustedOrigins = event.locals.auth?.auth.config.trustedOrigins ?? [];
    const safeLocation = validateRedirectUrl(options.redirectTo, trustedOrigins);
    if (options.redirect) {
      options.redirect(302, safeLocation);
    }
    throw new SeakitAuthRedirect(302, safeLocation);
  }

  if (options.error) {
    options.error(401, { message: 'Authentication is required.', code: 'AUTH_UNAUTHORIZED' });
  }
  throw new SeakitAuthHttpError(401, 'Authentication is required.', 'AUTH_UNAUTHORIZED');
}

function defaultPermissionCheck(user: PublicUser, permission: string): boolean {
  const meta = user.metadata;
  if (!meta) return false;
  const perms = meta['permissions'];
  if (Array.isArray(perms) && perms.includes(permission)) {
    return true;
  }
  const roles = meta['roles'];
  if (Array.isArray(roles) && roles.includes('admin')) {
    return true;
  }
  return false;
}

/**
 * Enforces an authenticated session plus a granular permission check inside Seakit loaders,
 * form actions (`asActionFailure: true`), or API endpoints (`403 Forbidden`).
 */
export async function requirePermission(
  event: SeakitRequestEvent,
  permission: string,
  options: RequirePermissionOptions = {}
): Promise<
  | { readonly session: PublicSession; readonly user: PublicUser }
  | SeakitActionFailureLike<{ readonly code: string; readonly message: string }>
> {
  const { session, user } = requireSession(event, {
    ...(options.error !== undefined ? { error: options.error } : {}),
  });

  const allowed = options.check
    ? await options.check(user, session, permission)
    : defaultPermissionCheck(user, permission);

  if (allowed) {
    return { session, user };
  }

  const failureBody = {
    code: 'AUTHZ_FORBIDDEN',
    message: `Missing required permission: "${permission}".`,
  };

  if (options.asActionFailure) {
    if (options.fail) {
      return options.fail(403, failureBody);
    }
    return { status: 403, data: failureBody };
  }

  if (options.error) {
    options.error(403, failureBody);
  }
  throw new SeakitAuthHttpError(403, failureBody.message, failureBody.code);
}
