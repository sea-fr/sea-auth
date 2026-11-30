import {
  appendSetCookieToResponse,
  createAuthHandler,
  resolveRequestAuth,
  type AnySeaAuthEngine,
  type AuthHandlerOptions,
  type ResolvedRequestAuth,
  type SeaAuthLocalsContext,
} from '@sea-auth/http';
import {
  validateRedirectUrl,
  type PublicSession,
  type PublicUser,
} from 'sea-auth';

/* -------------------------------------------------------------------------- */
/* 1. Structural Contracts Matching @zee-js/zee & @zee-js/auth                 */
/* -------------------------------------------------------------------------- */

export type ZeeHookScope = 'local' | 'scoped' | 'global';

export type ZeeRedirectStatus = 301 | 302 | 303 | 307 | 308;

export interface ZeeCookieOptions {
  readonly domain?: string;
  readonly expires?: Date;
  readonly httpOnly?: boolean;
  readonly maxAge?: number;
  readonly path?: string;
  readonly priority?: 'low' | 'medium' | 'high';
  readonly partitioned?: boolean;
  readonly sameSite?: 'lax' | 'strict' | 'none' | boolean;
  readonly secure?: boolean;
}

export interface ZeeCookieEntry extends ZeeCookieOptions {
  readonly value?: string | undefined;
}

export interface ZeeCookieHandle<T = string | undefined> {
  value: T;
  set(options: ZeeCookieOptions & { readonly value?: T }): void;
  remove(options?: Pick<ZeeCookieOptions, 'domain' | 'path'>): void;
}

export interface ZeeSetContext {
  status: number;
  headers: Record<string, string>;
  cookie: Record<string, ZeeCookieEntry>;
}

/**
 * Enriched Sea Auth user augmented with `roles` and `permissions` top-level arrays
 * for direct interoperability with `@zee-js/auth` `AuthSubject` (`requireRoles`, `requirePermissions`, `rbac()`).
 */
export type ZeeAuthUser<TUser extends PublicUser = PublicUser> = TUser & {
  readonly roles: readonly string[];
  readonly permissions: readonly string[];
};

export interface SeaAuthZeeLocals<
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
> extends SeaAuthLocalsContext {
  readonly user: ZeeAuthUser<TUser> | null;
  readonly session: TSession | null;
}

export interface ZeeDerivedAuth<
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
> {
  readonly seaAuth: SeaAuthZeeLocals<TUser, TSession>;
  readonly user: ZeeAuthUser<TUser> | null;
  readonly session: TSession | null;
}

/**
 * Structural contract matching `@zee-js/zee`'s `ZeeContext`.
 */
export interface ZeeContextLike<
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
> {
  readonly request: Request;
  readonly path?: string;
  readonly route?: string;
  readonly url?: string;
  readonly params?: Record<string, string | undefined>;
  readonly query?: Record<string, string | string[] | undefined>;
  readonly headers?: Record<string, string | undefined>;
  readonly cookie?: Record<string, ZeeCookieHandle>;
  readonly body?: unknown;
  readonly set: ZeeSetContext;
  readonly store?: Record<string, unknown>;
  readonly seaAuth?: SeaAuthZeeLocals<TUser, TSession>;
  readonly user?: ZeeAuthUser<TUser> | null;
  readonly session?: TSession | null;
  redirect?(url: string, status?: ZeeRedirectStatus): Response;
}

export interface ZeeMacroHookConfig<TCtx extends ZeeContextLike = ZeeContextLike> {
  readonly order?: number;
  readonly beforeHandle?:
    | ((ctx: TCtx) => Promise<Response | void> | Response | void)
    | readonly ((ctx: TCtx) => Promise<Response | void> | Response | void)[];
  readonly resolve?: (
    ctx: TCtx
  ) =>
    | Promise<Record<string, unknown> | Response>
    | Record<string, unknown>
    | Response;
}

/**
 * Structural contract matching `@zee-js/zee`'s `Zee` application instance.
 */
export interface ZeeAppLike<
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
> {
  decorate?(key: string, value: unknown): unknown;
  all(
    path: string,
    handler: (ctx: ZeeContextLike<TUser, TSession>) => Promise<Response> | Response
  ): unknown;
  derive?(
    fn: (ctx: ZeeContextLike<TUser, TSession>) => Promise<ZeeDerivedAuth<TUser, TSession>>,
    options?: { readonly scope?: ZeeHookScope }
  ): unknown;
  onAfterHandle?(
    fn: (
      ctx: ZeeContextLike<TUser, TSession> & { readonly response?: unknown }
    ) => Promise<unknown> | unknown,
    options?: { readonly scope?: ZeeHookScope }
  ): unknown;
  onMapResponse?(
    fn: (
      ctx: ZeeContextLike<TUser, TSession> & { readonly response?: unknown }
    ) => Promise<Response | void> | Response | void,
    options?: { readonly scope?: ZeeHookScope }
  ): unknown;
  macro?(definitions: Record<string, unknown>): unknown;
  onStart?(fn: () => Promise<void> | void): unknown;
  onStop?(fn: () => Promise<void> | void): unknown;
}

/* -------------------------------------------------------------------------- */
/* 2. Zee-Compatible Error Classes                                             */
/* -------------------------------------------------------------------------- */

export interface ZeeErrorOptions {
  readonly status?: number;
  readonly code?: string;
  readonly expose?: boolean;
  readonly details?: unknown;
  readonly headers?: Record<string, string>;
  readonly cause?: unknown;
}

/**
 * Matches `@zee-js/zee`'s `ZeeError` contract (`status`, `code`, `expose`, `details`, `headers`).
 */
export class ZeeAuthError extends Error {
  public readonly status: number;
  public readonly code: string;
  public readonly expose: boolean;
  public readonly details?: unknown;
  public readonly headers: Record<string, string> | undefined;

  public constructor(message: string, options: ZeeErrorOptions = {}) {
    super(message, options.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = new.target.name;
    this.status = options.status ?? 401;
    this.code = options.code ?? 'UNAUTHORIZED';
    this.expose = options.expose ?? this.status < 500;
    this.details = options.details;
    this.headers = options.headers;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export class ZeeUnauthorizedError extends ZeeAuthError {
  public constructor(message = 'Authentication is required.', options: ZeeErrorOptions = {}) {
    super(message, {
      ...options,
      status: 401,
      code: options.code ?? 'AUTH_UNAUTHORIZED',
      expose: options.expose ?? true,
    });
  }
}

export class ZeeForbiddenError extends ZeeAuthError {
  public constructor(message = 'Access denied.', options: ZeeErrorOptions = {}) {
    super(message, {
      ...options,
      status: 403,
      code: options.code ?? 'AUTHZ_FORBIDDEN',
      expose: options.expose ?? true,
    });
  }
}

/* -------------------------------------------------------------------------- */
/* 3. Request-Scoped Single-Pass Session & User Resolution                     */
/* -------------------------------------------------------------------------- */

const REQUEST_RESOLUTION_CACHE = new WeakMap<Request, Promise<ResolvedRequestAuth>>();
const REQUEST_SET_COOKIE_CACHE = new WeakMap<Request, string>();
const REQUEST_LOCALS_CACHE = new WeakMap<Request, SeaAuthZeeLocals>();

function extractStringArray(value: unknown): readonly string[] {
  if (typeof value === 'string' && value.trim().length > 0) {
    return [value.trim()];
  }
  if (Array.isArray(value)) {
    return value.filter((item): item is string => typeof item === 'string' && item.length > 0);
  }
  return [];
}

/**
 * Augments a `PublicUser` with top-level `roles` and `permissions` arrays extracted from
 * `user.metadata` / `session.metadata` so `@zee-js/auth` RBAC helpers work out of the box.
 */
export function enrichZeeUser<TUser extends PublicUser = PublicUser>(
  user: TUser,
  session: PublicSession | null
): ZeeAuthUser<TUser> {
  const userMeta = user.metadata ?? {};
  const sessionMeta = session?.metadata ?? {};

  const roles = extractStringArray(
    userMeta['roles'] ?? userMeta['role'] ?? sessionMeta['roles'] ?? sessionMeta['role']
  );
  const permissions = extractStringArray(
    userMeta['permissions'] ?? sessionMeta['permissions']
  );

  return Object.freeze({
    ...user,
    roles: Object.freeze([...roles]),
    permissions: Object.freeze([...permissions]),
  });
}

/**
 * Resolves the verified Sea Auth session for a Zee request at most once per `Request`.
 */
export async function resolveZeeAuth<
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
>(
  ctx: { readonly request: Request; readonly set?: ZeeSetContext },
  auth: AnySeaAuthEngine,
  options?: { readonly trustProxy?: boolean }
): Promise<{
  readonly locals: SeaAuthZeeLocals<TUser, TSession>;
  readonly resolved: ResolvedRequestAuth;
}> {
  let pending = REQUEST_RESOLUTION_CACHE.get(ctx.request);
  if (!pending) {
    pending = resolveRequestAuth(auth, ctx.request.headers, {
      ...(options?.trustProxy !== undefined ? { trustProxy: options.trustProxy } : {}),
    });
    REQUEST_RESOLUTION_CACHE.set(ctx.request, pending);
  }

  const resolved = await pending;
  const session = (resolved.session as TSession | null) ?? null;
  const rawUser = (resolved.user as TUser | null) ?? null;
  const user = rawUser ? enrichZeeUser<TUser>(rawUser, session) : null;

  if (resolved.setCookie) {
    REQUEST_SET_COOKIE_CACHE.set(ctx.request, resolved.setCookie);
    if (ctx.set && !ctx.set.headers['set-cookie']) {
      ctx.set.headers['set-cookie'] = resolved.setCookie;
    }
  }

  const locals: SeaAuthZeeLocals<TUser, TSession> = {
    auth,
    user,
    session,
  };
  REQUEST_LOCALS_CACHE.set(ctx.request, locals);

  return { locals, resolved };
}

/**
 * Reads the resolved `SeaAuthZeeLocals` from a `ZeeContext` or request cache.
 */
export function getZeeAuth<
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
>(ctx: ZeeContextLike<TUser, TSession>): SeaAuthZeeLocals<TUser, TSession> | undefined {
  if (ctx.seaAuth) {
    return ctx.seaAuth;
  }
  return REQUEST_LOCALS_CACHE.get(ctx.request) as SeaAuthZeeLocals<TUser, TSession> | undefined;
}

/**
 * Reads the authenticated `ZeeAuthUser` from a `ZeeContext`, or `null` if unauthenticated.
 */
export function getZeeUser<TUser extends PublicUser = PublicUser>(
  ctx: ZeeContextLike<TUser>
): ZeeAuthUser<TUser> | null {
  return ctx.user ?? getZeeAuth<TUser>(ctx)?.user ?? null;
}

/**
 * Reads the active `PublicSession` from a `ZeeContext`, or `null` if unauthenticated.
 */
export function getZeeSession<TSession extends PublicSession = PublicSession>(
  ctx: ZeeContextLike<PublicUser, TSession>
): TSession | null {
  return ctx.session ?? getZeeAuth<PublicUser, TSession>(ctx)?.session ?? null;
}

/* -------------------------------------------------------------------------- */
/* 4. Auth Route Handler & Derive Hook                                         */
/* -------------------------------------------------------------------------- */

/**
 * Creates a Zee route handler mounting all Sea Auth REST & plugin endpoints
 * on `.all('/api/auth', handler)` and `.all('/api/auth/*', handler)`.
 */
export function createZeeAuthHandler(
  auth: AnySeaAuthEngine,
  options: AuthHandlerOptions = {}
): (ctx: { readonly request: Request }) => Promise<Response> {
  const handler = createAuthHandler(auth, options);
  return async function seaAuthZeeHandler({ request }): Promise<Response> {
    return handler(request);
  };
}

/**
 * Creates a Zee `.derive()` callback returning `{ seaAuth, user, session }` with
 * per-request memoization and sliding-session `Set-Cookie` propagation.
 */
export function createZeeAuthDerive<
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
>(
  auth: AnySeaAuthEngine,
  options?: { readonly trustProxy?: boolean }
): (ctx: { readonly request: Request; readonly set: ZeeSetContext }) => Promise<ZeeDerivedAuth<TUser, TSession>> {
  return async function seaAuthZeeDerive(ctx) {
    const { locals } = await resolveZeeAuth<TUser, TSession>(ctx, auth, options);
    return {
      seaAuth: locals,
      user: locals.user,
      session: locals.session,
    };
  };
}

/* -------------------------------------------------------------------------- */
/* 5. Route Protection & Authorization Guards                                  */
/* -------------------------------------------------------------------------- */

function buildJsonErrorResponse(status: number, code: string, message: string): Response {
  return new Response(
    JSON.stringify({
      error: {
        code,
        message,
      },
    }),
    {
      status,
      headers: {
        'content-type': 'application/json; charset=utf-8',
        'cache-control': 'no-store, no-cache, must-revalidate',
        'x-content-type-options': 'nosniff',
      },
    }
  );
}

function buildRedirectResponse(ctx: ZeeContextLike, location: string): Response {
  if (typeof ctx.redirect === 'function') {
    const res = ctx.redirect(location, 302);
    res.headers.set('cache-control', 'no-store');
    return res;
  }
  return new Response(null, {
    status: 302,
    headers: {
      location,
      'cache-control': 'no-store',
    },
  });
}

export interface RequireZeeAuthOptions<
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
> {
  /** Optional fallback `SeaAuthEngine` if `.derive()` was not registered globally. */
  readonly auth?: AnySeaAuthEngine;
  /** Optional relative path or trusted origin for browser redirect (`302`). */
  readonly redirectTo?: string;
  /** When `true`, throws `ZeeUnauthorizedError` instead of returning a `401` JSON `Response`. */
  readonly throwError?: boolean;
  /** Custom unauthorized response callback. */
  readonly onUnauthorized?: (
    ctx: ZeeContextLike<TUser, TSession>
  ) => Response | Promise<Response>;
}

/**
 * Zee `beforeHandle` guard requiring an authenticated user and valid session.
 */
export function requireZeeAuth<
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
>(
  options: RequireZeeAuthOptions<TUser, TSession> = {}
): (ctx: ZeeContextLike<TUser, TSession>) => Promise<Response | undefined> {
  return async function seaAuthRequireZeeAuth(ctx) {
    let locals = getZeeAuth(ctx);
    if (!locals && options.auth) {
      const resolved = await resolveZeeAuth<TUser, TSession>(ctx, options.auth);
      locals = resolved.locals;
    }

    const user = ctx.user ?? locals?.user ?? null;
    const session = ctx.session ?? locals?.session ?? null;

    if (user && session) {
      return undefined;
    }

    if (options.onUnauthorized) {
      return options.onUnauthorized(ctx);
    }

    if (options.redirectTo !== undefined) {
      const trustedOrigins =
        locals?.auth.config.trustedOrigins ?? options.auth?.config.trustedOrigins ?? [];
      const safeLocation = validateRedirectUrl(options.redirectTo, trustedOrigins);
      return buildRedirectResponse(ctx, safeLocation);
    }

    if (options.throwError) {
      throw new ZeeUnauthorizedError('Authentication is required.');
    }

    return buildJsonErrorResponse(401, 'AUTH_UNAUTHORIZED', 'Authentication is required.');
  };
}

export interface RequireZeeGuestOptions<
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
> {
  readonly auth?: AnySeaAuthEngine;
  readonly redirectTo?: string;
  readonly throwError?: boolean;
  readonly onAuthenticated?: (
    ctx: ZeeContextLike<TUser, TSession>
  ) => Response | Promise<Response>;
}

/**
 * Zee `beforeHandle` guard allowing only unauthenticated (guest) requests.
 */
export function requireZeeGuest<
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
>(
  options: RequireZeeGuestOptions<TUser, TSession> = {}
): (ctx: ZeeContextLike<TUser, TSession>) => Promise<Response | undefined> {
  return async function seaAuthRequireZeeGuest(ctx) {
    let locals = getZeeAuth(ctx);
    if (!locals && options.auth) {
      const resolved = await resolveZeeAuth<TUser, TSession>(ctx, options.auth);
      locals = resolved.locals;
    }

    const user = ctx.user ?? locals?.user ?? null;
    const session = ctx.session ?? locals?.session ?? null;

    if (!user || !session) {
      return undefined;
    }

    if (options.onAuthenticated) {
      return options.onAuthenticated(ctx);
    }

    if (options.redirectTo !== undefined) {
      const trustedOrigins =
        locals?.auth.config.trustedOrigins ?? options.auth?.config.trustedOrigins ?? [];
      const safeLocation = validateRedirectUrl(options.redirectTo, trustedOrigins);
      return buildRedirectResponse(ctx, safeLocation);
    }

    if (options.throwError) {
      throw new ZeeForbiddenError('Guest access only.');
    }

    return buildJsonErrorResponse(403, 'AUTHZ_GUEST_ONLY', 'Guest access only.');
  };
}

export interface RequireZeeRolesOptions<
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
> {
  readonly auth?: AnySeaAuthEngine;
  readonly mode?: 'any' | 'all';
  readonly throwError?: boolean;
  readonly onUnauthorized?: (
    ctx: ZeeContextLike<TUser, TSession>
  ) => Response | Promise<Response>;
  readonly onForbidden?: (
    ctx: ZeeContextLike<TUser, TSession>,
    missingRoles: readonly string[]
  ) => Response | Promise<Response>;
}

/**
 * Zee `beforeHandle` authorization guard checking user roles (`401` if unauthenticated, `403` if missing role).
 */
export function requireZeeRoles<
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
>(
  roles: string | readonly string[],
  options: RequireZeeRolesOptions<TUser, TSession> = {}
): (ctx: ZeeContextLike<TUser, TSession>) => Promise<Response | undefined> {
  const required = typeof roles === 'string' ? [roles] : [...roles];
  const mode = options.mode ?? 'any';

  return async function seaAuthRequireZeeRoles(ctx) {
    let locals = getZeeAuth(ctx);
    if (!locals && options.auth) {
      const resolved = await resolveZeeAuth<TUser, TSession>(ctx, options.auth);
      locals = resolved.locals;
    }

    const user = ctx.user ?? locals?.user ?? null;
    const session = ctx.session ?? locals?.session ?? null;

    if (!user || !session) {
      if (options.onUnauthorized) return options.onUnauthorized(ctx);
      if (options.throwError) throw new ZeeUnauthorizedError('Authentication is required.');
      return buildJsonErrorResponse(401, 'AUTH_UNAUTHORIZED', 'Authentication is required.');
    }

    const userRoles = user.roles;
    const allowed =
      mode === 'all'
        ? required.every((r) => userRoles.includes(r))
        : required.some((r) => userRoles.includes(r));

    if (allowed) {
      return undefined;
    }

    const missing = required.filter((r) => !userRoles.includes(r));
    if (options.onForbidden) {
      return options.onForbidden(ctx, missing);
    }
    if (options.throwError) {
      throw new ZeeForbiddenError(`Missing required role: ${required.join(', ')}.`);
    }
    return buildJsonErrorResponse(
      403,
      'AUTHZ_FORBIDDEN',
      `Missing required role: ${required.join(', ')}.`
    );
  };
}

export interface RequireZeePermissionsOptions<
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
> {
  readonly auth?: AnySeaAuthEngine;
  readonly mode?: 'all' | 'any';
  readonly throwError?: boolean;
  readonly check?: (
    user: ZeeAuthUser<TUser>,
    session: TSession,
    permission: string,
    ctx: ZeeContextLike<TUser, TSession>
  ) => boolean | Promise<boolean>;
  readonly onUnauthorized?: (
    ctx: ZeeContextLike<TUser, TSession>
  ) => Response | Promise<Response>;
  readonly onForbidden?: (
    ctx: ZeeContextLike<TUser, TSession>,
    missingPermissions: readonly string[]
  ) => Response | Promise<Response>;
}

function defaultZeePermissionMatch(
  user: ZeeAuthUser<PublicUser>,
  permission: string
): boolean {
  if (user.roles.includes('admin') || user.permissions.includes('*')) {
    return true;
  }
  if (user.permissions.includes(permission)) {
    return true;
  }
  const [resource] = permission.split(':');
  if (resource && user.permissions.includes(`${resource}:*`)) {
    return true;
  }
  return false;
}

/**
 * Zee `beforeHandle` authorization guard checking granular permissions (`401` if unauthenticated, `403` if forbidden).
 */
export function requireZeePermissions<
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
>(
  permissions: string | readonly string[],
  options: RequireZeePermissionsOptions<TUser, TSession> = {}
): (ctx: ZeeContextLike<TUser, TSession>) => Promise<Response | undefined> {
  const required = typeof permissions === 'string' ? [permissions] : [...permissions];
  const mode = options.mode ?? 'all';

  return async function seaAuthRequireZeePermissions(ctx) {
    let locals = getZeeAuth(ctx);
    if (!locals && options.auth) {
      const resolved = await resolveZeeAuth<TUser, TSession>(ctx, options.auth);
      locals = resolved.locals;
    }

    const user = ctx.user ?? locals?.user ?? null;
    const session = ctx.session ?? locals?.session ?? null;

    if (!user || !session) {
      if (options.onUnauthorized) return options.onUnauthorized(ctx);
      if (options.throwError) throw new ZeeUnauthorizedError('Authentication is required.');
      return buildJsonErrorResponse(401, 'AUTH_UNAUTHORIZED', 'Authentication is required.');
    }

    const missing: string[] = [];
    for (const perm of required) {
      const granted = options.check
        ? await options.check(user, session, perm, ctx)
        : defaultZeePermissionMatch(user, perm);
      if (!granted) {
        missing.push(perm);
      }
    }

    const allowed =
      mode === 'any' ? missing.length < required.length : missing.length === 0;

    if (allowed) {
      return undefined;
    }

    if (options.onForbidden) {
      return options.onForbidden(ctx, missing);
    }
    if (options.throwError) {
      throw new ZeeForbiddenError(`Missing required permission: ${missing.join(', ')}.`);
    }
    return buildJsonErrorResponse(
      403,
      'AUTHZ_FORBIDDEN',
      `Missing required permission: ${missing.join(', ')}.`
    );
  };
}

/**
 * Singular aliases for `requireZeeRoles` and `requireZeePermissions`.
 */
export const requireZeeRole = requireZeeRoles;
export const requireZeePermission = requireZeePermissions;


/* -------------------------------------------------------------------------- */
/* 6. Native Zee Plugin Descriptor (isZeePlugin-compatible)                    */
/* -------------------------------------------------------------------------- */

export interface ZeeSeaAuthPluginOptions extends AuthHandlerOptions {
  /** Override `auth.config.basePath` (default: `'/api/auth'`). */
  readonly basePath?: string;
  /** Hook propagation scope in Zee (`'global'` default so routes in parent app receive `{ user, session, seaAuth }`). */
  readonly scope?: ZeeHookScope;
  /** Optional deterministic seed for Zee's `computePluginKey(name, seed)` deduplication. */
  readonly seed?: unknown;
}

export interface ZeeSeaAuthPlugin<
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
> {
  /** Native `@zee-js/zee` `isZeePlugin()` brand. */
  readonly '~zeePlugin': true;
  readonly name: string;
  readonly seed: unknown;
  readonly basePath: string;
  readonly handler: (ctx: { readonly request: Request }) => Promise<Response>;
  readonly derive: (ctx: {
    readonly request: Request;
    readonly set: ZeeSetContext;
  }) => Promise<ZeeDerivedAuth<TUser, TSession>>;
  readonly requireAuth: typeof requireZeeAuth;
  readonly requireGuest: typeof requireZeeGuest;
  readonly requireRoles: typeof requireZeeRoles;
  readonly requirePermissions: typeof requireZeePermissions;
  readonly setup: <TApp extends ZeeAppLike<TUser, TSession>>(app: TApp) => TApp;
  readonly onStart: () => Promise<void>;
  readonly onStop: () => Promise<void>;
}

/**
 * Creates a native Zee plugin compatible with `app.use(zeeSeaAuth(auth, options))`.
 *
 * - Decorates `seaAuthEngine` on the Zee instance
 * - Mounts `ALL ${basePath}` and `ALL ${basePath}/*`
 * - Registers a scoped/global `.derive()` hook providing `{ seaAuth, user, session }`
 * - Appends sliding-session `Set-Cookie` headers onto outgoing `Response` instances
 * - Registers `.macro()` guards (`requireAuth`, `requireGuest`, `roles`, `permissions`)
 * - Hooks `onStart` (`auth.init()`) and `onStop` (`auth.destroy()`)
 */
export function createZeeAuthPlugin<
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
>(
  auth: AnySeaAuthEngine,
  options: ZeeSeaAuthPluginOptions = {}
): ZeeSeaAuthPlugin<TUser, TSession> {
  const rawBase = options.basePath ?? auth.config.basePath;
  const basePath = rawBase.startsWith('/')
    ? rawBase.replace(/\/+$/, '') || '/api/auth'
    : `/${rawBase.replace(/\/+$/, '')}`;
  const scope: ZeeHookScope = options.scope ?? 'global';

  const handler = createZeeAuthHandler(auth, options);
  const derive = createZeeAuthDerive<TUser, TSession>(
    auth,
    options.trustProxy !== undefined ? { trustProxy: options.trustProxy } : undefined
  );

  const setup = <TApp extends ZeeAppLike<TUser, TSession>>(app: TApp): TApp => {
    app.decorate?.('seaAuthEngine', auth);

    app.all(basePath, handler);
    app.all(`${basePath}/*`, handler);

    app.derive?.(derive, { scope });

    app.onMapResponse?.(
      (ctx) => {
        const refreshedCookie = REQUEST_SET_COOKIE_CACHE.get(ctx.request);
        if (refreshedCookie && ctx.response instanceof Response) {
          const existing = ctx.response.headers.get('set-cookie');
          if (!existing || !existing.includes(refreshedCookie)) {
            return appendSetCookieToResponse(ctx.response, refreshedCookie);
          }
        }
        return undefined;
      },
      { scope }
    );

    app.macro?.({
      requireAuth(enabled: boolean | RequireZeeAuthOptions<TUser, TSession>) {
        if (!enabled) return {};
        const guardOpts = typeof enabled === 'object' ? { auth, ...enabled } : { auth };
        return {
          beforeHandle: requireZeeAuth<TUser, TSession>(guardOpts),
        };
      },
      requireGuest(enabled: boolean | RequireZeeGuestOptions<TUser, TSession>) {
        if (!enabled) return {};
        const guardOpts = typeof enabled === 'object' ? { auth, ...enabled } : { auth };
        return {
          beforeHandle: requireZeeGuest<TUser, TSession>(guardOpts),
        };
      },
      roles(required: string | readonly string[]) {
        return {
          order: 10,
          beforeHandle: requireZeeRoles<TUser, TSession>(required, { auth }),
        };
      },
      permissions(required: string | readonly string[]) {
        return {
          order: 10,
          beforeHandle: requireZeePermissions<TUser, TSession>(required, { auth }),
        };
      },
    });

    app.onStart?.(async () => {
      await auth.init();
    });

    app.onStop?.(async () => {
      await auth.destroy();
    });

    return app;
  };

  return Object.freeze({
    '~zeePlugin': true as const,
    name: '@sea-auth/zee',
    seed: options.seed ?? { basePath, scope },
    basePath,
    handler,
    derive,
    requireAuth: requireZeeAuth,
    requireGuest: requireZeeGuest,
    requireRoles: requireZeeRoles,
    requirePermissions: requireZeePermissions,
    setup,
    async onStart() {
      await auth.init();
    },
    async onStop() {
      await auth.destroy();
    },
  });
}

/**
 * Primary ergonomic plugin factory for Zee (`app.use(zeeSeaAuth(auth))`).
 */
export const zeeSeaAuth = createZeeAuthPlugin;
export const zeeAuth = createZeeAuthPlugin;
