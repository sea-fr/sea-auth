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
/* 1. Structural Contracts Matching @forge-fr/core, @forge-fr/http & auth      */
/* -------------------------------------------------------------------------- */

/**
 * Symbol-backed context key contract compatible with `@forge-fr/http` `createContextKey<T>()`.
 */
export interface ForgeContextKey<T> {
  readonly id: symbol;
  readonly description: string;
  readonly hasDefault?: boolean;
  readonly defaultValue?: T;
  /** Phantom type brand for compile-time inference. */
  readonly __type?: T;
}

/**
 * Creates a symbol-backed `ForgeContextKey<T>` compatible with `@forge-fr/http`.
 */
export function createForgeContextKey<T>(description: string): ForgeContextKey<T> {
  return Object.freeze({
    id: Symbol(`forge.context.${description}`),
    description,
    hasDefault: false,
  });
}

/**
 * DI InjectionToken contract compatible with `@forge-fr/core` `createToken<T>()`.
 */
export interface ForgeInjectionToken<T> {
  readonly id: symbol;
  readonly description: string;
  readonly __type?: T;
}

export function createForgeToken<T>(description: string): ForgeInjectionToken<T> {
  return Object.freeze({
    id: Symbol(`forge.token.${description}`),
    description,
  });
}

export type ForgeRedirectStatusCode = 301 | 302 | 303 | 307 | 308;

export interface ForgeResponseHelperInit {
  readonly status?: number;
  readonly headers?: HeadersInit;
}

/**
 * Structural contract matching `@forge-fr/http`'s `ForgeContext`.
 * Supports custom user & session generics without any unsafe `any` usage.
 */
export interface ForgeContextLike<
  TParams extends Readonly<Record<string, string>> = Readonly<Record<string, string>>,
  TQuery extends Readonly<Record<string, string>> = Readonly<Record<string, string>>,
> {
  readonly request: Request;
  readonly method?: string;
  readonly url?: URL;
  readonly path?: string;
  readonly headers?: Headers;
  readonly params?: TParams;
  readonly query?: TQuery;
  readonly requestId?: string;
  readonly remoteAddress?: string | undefined;
  get?<T>(key: ForgeContextKey<T>): T | undefined;
  set?<T>(key: ForgeContextKey<T>, value: T): unknown;
  has?<T>(key: ForgeContextKey<T>): boolean;
  delete?<T>(key: ForgeContextKey<T>): boolean;
  getState?<T = unknown>(key: string): T | undefined;
  setState?<T = unknown>(key: string, value: T): unknown;
  appendHeader?(name: string, value: string): unknown;
  setHeader?(name: string, value: string): unknown;
  json?(data: unknown, init?: ForgeResponseHelperInit): Response;
  redirect?(location: string, statusCode?: ForgeRedirectStatusCode): Response;
}

export type ForgeRouteHandlerResult =
  | Response
  | Record<string, unknown>
  | readonly unknown[]
  | string
  | number
  | boolean
  | null
  | void;

export type ForgeMiddlewareNext = () => Promise<Response>;

export type ForgeMiddleware<TCtx extends ForgeContextLike = ForgeContextLike> = (
  ctx: TCtx,
  next: ForgeMiddlewareNext
) => Promise<Response | void> | Response | void;

export type ForgeRouteHandler<TCtx extends ForgeContextLike = ForgeContextLike> = (
  ctx: TCtx
) => Promise<ForgeRouteHandlerResult> | ForgeRouteHandlerResult;

export type ForgeMiddlewareTier = 'global' | 'module' | 'group' | 'route';

export interface ForgeMiddlewareRegistrationOptions {
  readonly tier?: ForgeMiddlewareTier;
  readonly priority?: number;
  readonly name?: string;
}

/**
 * Structural contract matching `@forge-fr/http`'s `ForgeHttpApp`.
 */
export interface ForgeHttpAppLike<TCtx extends ForgeContextLike = ForgeContextLike> {
  use(
    middleware: ForgeMiddleware<TCtx>,
    options?: ForgeMiddlewareRegistrationOptions
  ): unknown;
  all(path: string, handler: ForgeRouteHandler<TCtx>): unknown;
  registerProvider?(
    provider: { readonly token: ForgeInjectionToken<unknown>; readonly useValue: unknown },
    options?: { readonly export?: boolean }
  ): unknown;
}

/**
 * Structural contract matching `@forge-fr/auth`'s `AuthIdentity`.
 */
export interface ForgeAuthIdentity<
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
> {
  readonly subject: string;
  readonly method: 'sea_auth' | (string & {});
  readonly sessionId?: string;
  readonly tenantId?: string;
  readonly roles: readonly string[];
  readonly permissions: readonly string[];
  readonly scopes: readonly string[];
  readonly claims: Readonly<{
    readonly user: TUser;
    readonly session: TSession;
    readonly [key: string]: unknown;
  }>;
}

/**
 * Structural contract matching `@forge-fr/auth`'s `AuthStrategy`.
 */
export interface ForgeAuthStrategy<
  TCtx extends ForgeContextLike = ForgeContextLike,
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
> {
  readonly name: string;
  authenticate(ctx: TCtx): Promise<ForgeAuthIdentity<TUser, TSession> | null>;
}

/* -------------------------------------------------------------------------- */
/* 2. ForgeJS-Compatible Error Classes                                         */
/* -------------------------------------------------------------------------- */

export interface ForgeErrorDetails {
  readonly code?: string;
  readonly statusCode?: number;
  readonly expose?: boolean;
  readonly details?: Readonly<Record<string, unknown>>;
  readonly cause?: unknown;
}

export class ForgeAuthError extends Error {
  public readonly code: string;
  public readonly statusCode: number;
  public readonly expose: boolean;
  public readonly details?: Readonly<Record<string, unknown>>;
  public readonly timestamp: string;

  public constructor(message: string, options: ForgeErrorDetails = {}) {
    super(message, options.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = new.target.name;
    this.statusCode = options.statusCode ?? 401;
    this.code = options.code ?? 'UNAUTHORIZED';
    this.expose = options.expose ?? this.statusCode < 500;
    if (options.details !== undefined) {
      this.details = options.details;
    }
    this.timestamp = new Date().toISOString();
    Object.setPrototypeOf(this, new.target.prototype);
  }

  public toPublicJSON(options?: { readonly requestId?: string }): {
    readonly error: {
      readonly code: string;
      readonly message: string;
      readonly requestId?: string;
      readonly details?: Readonly<Record<string, unknown>>;
    };
  } {
    return {
      error: {
        code: this.code,
        message: this.expose ? this.message : 'Internal Server Error',
        ...(options?.requestId !== undefined ? { requestId: options.requestId } : {}),
        ...(this.expose && this.details !== undefined ? { details: this.details } : {}),
      },
    };
  }
}

export class ForgeUnauthorizedError extends ForgeAuthError {
  public constructor(
    message = 'Authentication is required.',
    options: Omit<ForgeErrorDetails, 'statusCode'> = {}
  ) {
    super(message, {
      ...options,
      code: options.code ?? 'AUTH_UNAUTHORIZED',
      statusCode: 401,
      expose: options.expose ?? true,
    });
  }
}

export class ForgeForbiddenError extends ForgeAuthError {
  public constructor(
    message = 'Access denied.',
    options: Omit<ForgeErrorDetails, 'statusCode'> = {}
  ) {
    super(message, {
      ...options,
      code: options.code ?? 'AUTHZ_FORBIDDEN',
      statusCode: 403,
      expose: options.expose ?? true,
    });
  }
}

/* -------------------------------------------------------------------------- */
/* 3. Typed Context Keys & Single-Pass Request Resolution                      */
/* -------------------------------------------------------------------------- */

export interface SeaAuthForgeLocals<
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
> extends SeaAuthLocalsContext {
  readonly session: TSession | null;
  readonly user: TUser | null;
  readonly identity: ForgeAuthIdentity<TUser, TSession> | null;
}

export const SeaAuthContextKey: ForgeContextKey<SeaAuthForgeLocals> =
  createForgeContextKey<SeaAuthForgeLocals>('sea-auth.locals');

export const SeaAuthUserKey: ForgeContextKey<PublicUser | null> =
  createForgeContextKey<PublicUser | null>('sea-auth.user');

export const SeaAuthSessionKey: ForgeContextKey<PublicSession | null> =
  createForgeContextKey<PublicSession | null>('sea-auth.session');

/**
 * Matches `@forge-fr/auth`'s `AuthIdentityKey` description (`auth.identity`).
 */
export const ForgeAuthIdentityKey: ForgeContextKey<ForgeAuthIdentity> =
  createForgeContextKey<ForgeAuthIdentity>('auth.identity');

export const SeaAuthForgeTokens = Object.freeze({
  auth: createForgeToken<AnySeaAuthEngine>('SeaAuthEngine'),
});

const CONTEXT_LOCALS_MAP = new WeakMap<object, SeaAuthForgeLocals>();
const CONTEXT_IDENTITY_MAP = new WeakMap<object, ForgeAuthIdentity>();
const REQUEST_RESOLUTION_CACHE = new WeakMap<Request, Promise<ResolvedRequestAuth>>();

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
 * Builds an immutable `@forge-fr/auth`-compatible `AuthIdentity` from a verified Sea Auth user & session.
 */
export function buildForgeAuthIdentity<
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
>(user: TUser, session: TSession): ForgeAuthIdentity<TUser, TSession> {
  const userMeta = user.metadata ?? {};
  const sessionMeta = session.metadata ?? {};

  const roles = extractStringArray(
    userMeta['roles'] ?? userMeta['role'] ?? sessionMeta['roles'] ?? sessionMeta['role']
  );
  const permissions = extractStringArray(
    userMeta['permissions'] ?? sessionMeta['permissions']
  );
  const scopes = extractStringArray(userMeta['scopes'] ?? sessionMeta['scopes']);
  const rawTenant =
    sessionMeta['organizationId'] ??
    sessionMeta['tenantId'] ??
    userMeta['organizationId'] ??
    userMeta['tenantId'];
  const tenantId = typeof rawTenant === 'string' && rawTenant.length > 0 ? rawTenant : undefined;

  return Object.freeze({
    subject: user.id,
    method: 'sea_auth',
    sessionId: session.id,
    ...(tenantId !== undefined ? { tenantId } : {}),
    roles: Object.freeze([...roles]),
    permissions: Object.freeze([...permissions]),
    scopes: Object.freeze([...scopes]),
    claims: Object.freeze({
      user,
      session,
    }),
  });
}

/**
 * Stores verified Sea Auth state and `@forge-fr/auth` `AuthIdentity` onto a `ForgeContext`.
 */
export function setSeaAuthContext<
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
>(
  ctx: ForgeContextLike,
  locals: SeaAuthForgeLocals<TUser, TSession>,
  identityKey: ForgeContextKey<ForgeAuthIdentity> = ForgeAuthIdentityKey
): void {
  CONTEXT_LOCALS_MAP.set(ctx, locals);
  if (locals.identity) {
    CONTEXT_IDENTITY_MAP.set(ctx, locals.identity);
  }

  if (typeof ctx.set === 'function') {
    ctx.set(SeaAuthContextKey, locals);
    ctx.set(SeaAuthUserKey, locals.user);
    ctx.set(SeaAuthSessionKey, locals.session);
    if (locals.identity) {
      ctx.set(identityKey, locals.identity);
    }
  } else if (typeof ctx.setState === 'function') {
    ctx.setState('sea-auth.locals', locals);
    ctx.setState('sea-auth.user', locals.user);
    ctx.setState('sea-auth.session', locals.session);
    if (locals.identity) {
      ctx.setState('auth.identity', locals.identity);
    }
  }
}

/**
 * Reads the resolved `SeaAuthForgeLocals` from a `ForgeContext` if present.
 */
export function getSeaAuth<
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
>(ctx: ForgeContextLike): SeaAuthForgeLocals<TUser, TSession> | undefined {
  if (typeof ctx.get === 'function') {
    const fromKey = ctx.get(SeaAuthContextKey);
    if (fromKey !== undefined) {
      return fromKey as SeaAuthForgeLocals<TUser, TSession>;
    }
  }
  if (typeof ctx.getState === 'function') {
    const fromState = ctx.getState<SeaAuthForgeLocals<TUser, TSession>>('sea-auth.locals');
    if (fromState !== undefined) {
      return fromState;
    }
  }
  return CONTEXT_LOCALS_MAP.get(ctx) as SeaAuthForgeLocals<TUser, TSession> | undefined;
}

/**
 * Reads the authenticated `PublicUser` from a `ForgeContext`, or `null` if unauthenticated.
 */
export function getSeaUser<TUser extends PublicUser = PublicUser>(
  ctx: ForgeContextLike
): TUser | null {
  return getSeaAuth<TUser>(ctx)?.user ?? null;
}

/**
 * Reads the active `PublicSession` from a `ForgeContext`, or `null` if unauthenticated.
 */
export function getSeaSession<TSession extends PublicSession = PublicSession>(
  ctx: ForgeContextLike
): TSession | null {
  return getSeaAuth<PublicUser, TSession>(ctx)?.session ?? null;
}

/**
 * Reads the `@forge-fr/auth`-compatible `AuthIdentity` from a `ForgeContext`.
 */
export function getForgeIdentity<
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
>(
  ctx: ForgeContextLike,
  identityKey: ForgeContextKey<ForgeAuthIdentity> = ForgeAuthIdentityKey
): ForgeAuthIdentity<TUser, TSession> | undefined {
  if (typeof ctx.get === 'function') {
    const typed = ctx.get(identityKey);
    if (typed !== undefined) {
      return typed as ForgeAuthIdentity<TUser, TSession>;
    }
  }
  return (
    getSeaAuth<TUser, TSession>(ctx)?.identity ??
    (CONTEXT_IDENTITY_MAP.get(ctx) as ForgeAuthIdentity<TUser, TSession> | undefined)
  );
}

/**
 * Synchronously returns the authenticated `{ user, session, identity, auth }` from `ctx`,
 * or throws `ForgeUnauthorizedError` (`401`) if unauthenticated.
 */
export function requireSeaAuth<
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
>(
  ctx: ForgeContextLike
): {
  readonly auth: AnySeaAuthEngine;
  readonly user: TUser;
  readonly session: TSession;
  readonly identity: ForgeAuthIdentity<TUser, TSession>;
} {
  const locals = getSeaAuth<TUser, TSession>(ctx);
  if (!locals || !locals.user || !locals.session || !locals.identity) {
    throw new ForgeUnauthorizedError('Authentication is required.');
  }
  return {
    auth: locals.auth,
    user: locals.user,
    session: locals.session,
    identity: locals.identity,
  };
}

/**
 * Resolves the Sea Auth session for a `ForgeContext` at most once per underlying `Request`.
 */
export async function resolveForgeRequestAuth<
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
>(
  auth: AnySeaAuthEngine,
  ctx: ForgeContextLike,
  options?: {
    readonly trustProxy?: boolean;
    readonly identityKey?: ForgeContextKey<ForgeAuthIdentity>;
    readonly mapIdentity?: (
      user: TUser,
      session: TSession
    ) => ForgeAuthIdentity<TUser, TSession>;
  }
): Promise<{
  readonly locals: SeaAuthForgeLocals<TUser, TSession>;
  readonly resolved: ResolvedRequestAuth;
}> {
  let pending = REQUEST_RESOLUTION_CACHE.get(ctx.request);
  if (!pending) {
    const headers = ctx.headers ?? ctx.request.headers;
    pending = resolveRequestAuth(auth, headers, {
      ...(ctx.remoteAddress !== undefined ? { ipAddress: ctx.remoteAddress } : {}),
      ...(options?.trustProxy !== undefined ? { trustProxy: options.trustProxy } : {}),
    });
    REQUEST_RESOLUTION_CACHE.set(ctx.request, pending);
  }

  const resolved = await pending;
  const user = (resolved.user as TUser | null) ?? null;
  const session = (resolved.session as TSession | null) ?? null;
  const identity =
    user && session
      ? options?.mapIdentity
        ? options.mapIdentity(user, session)
        : buildForgeAuthIdentity<TUser, TSession>(user, session)
      : null;

  const locals: SeaAuthForgeLocals<TUser, TSession> = {
    auth,
    user,
    session,
    identity,
  };

  setSeaAuthContext(ctx, locals, options?.identityKey ?? ForgeAuthIdentityKey);
  return { locals, resolved };
}

/* -------------------------------------------------------------------------- */
/* 4. Route Handler, Middleware, Strategy & Mounting                           */
/* -------------------------------------------------------------------------- */

export interface ForgeAuthMiddlewareOptions<
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
> {
  readonly trustProxy?: boolean;
  /**
   * Optional custom `@forge-fr/auth` `AuthIdentityKey` so `getAuth(ctx)` and
   * `@forge-fr/authorization` middlewares read the same symbol instance if imported from `@forge-fr/auth`.
   */
  readonly identityKey?: ForgeContextKey<ForgeAuthIdentity>;
  readonly mapIdentity?: (
    user: TUser,
    session: TSession
  ) => ForgeAuthIdentity<TUser, TSession>;
}

/**
 * Creates a native ForgeJS `ForgeRouteHandler` mounting all Sea Auth REST & plugin endpoints.
 */
export function createForgeAuthHandler<TCtx extends ForgeContextLike = ForgeContextLike>(
  auth: AnySeaAuthEngine,
  options: AuthHandlerOptions = {}
): (ctx: TCtx) => Promise<Response> {
  const handler = createAuthHandler(auth, options);

  return async function seaAuthForgeRouteHandler(ctx: TCtx): Promise<Response> {
    return handler(ctx.request, {
      ...(ctx.remoteAddress !== undefined ? { ipAddress: ctx.remoteAddress } : {}),
    });
  };
}

/**
 * Creates a ForgeJS `ForgeMiddleware` that resolves the verified Sea Auth session once per request,
 * populates `SeaAuthContextKey`, `SeaAuthUserKey`, `SeaAuthSessionKey`, and `ForgeAuthIdentityKey`,
 * and forwards sliding-session `Set-Cookie` headers onto the response.
 */
export function createForgeAuthMiddleware<
  TCtx extends ForgeContextLike = ForgeContextLike,
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
>(
  auth: AnySeaAuthEngine,
  options: ForgeAuthMiddlewareOptions<TUser, TSession> = {}
): ForgeMiddleware<TCtx> {
  return async function seaAuthForgeMiddleware(ctx: TCtx, next: ForgeMiddlewareNext) {
    const { resolved } = await resolveForgeRequestAuth<TUser, TSession>(auth, ctx, options);

    if (resolved.setCookie && typeof ctx.appendHeader === 'function') {
      ctx.appendHeader('set-cookie', resolved.setCookie);
    }

    const response = await next();
    if (resolved.setCookie && response instanceof Response) {
      const existing = response.headers.get('set-cookie');
      if (!existing || !existing.includes(resolved.setCookie)) {
        return appendSetCookieToResponse(response, resolved.setCookie);
      }
    }
    return response;
  };
}

export interface ForgeSeaAuthStrategyOptions<
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
> extends ForgeAuthMiddlewareOptions<TUser, TSession> {
  readonly name?: string;
}

/**
 * Creates an `@forge-fr/auth`-compatible `AuthStrategy` (`{ name: 'sea_auth', authenticate(ctx) }`)
 * so Sea Auth can be plugged directly into ForgeJS's `createAuthMiddleware({ strategies: [...] })`.
 */
export function createForgeSeaAuthStrategy<
  TCtx extends ForgeContextLike = ForgeContextLike,
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
>(
  auth: AnySeaAuthEngine,
  options: ForgeSeaAuthStrategyOptions<TUser, TSession> = {}
): ForgeAuthStrategy<TCtx, TUser, TSession> {
  return {
    name: options.name ?? 'sea_auth',
    async authenticate(ctx: TCtx): Promise<ForgeAuthIdentity<TUser, TSession> | null> {
      const { locals, resolved } = await resolveForgeRequestAuth<TUser, TSession>(
        auth,
        ctx,
        options
      );
      if (resolved.setCookie && typeof ctx.appendHeader === 'function') {
        ctx.appendHeader('set-cookie', resolved.setCookie);
      }
      return locals.identity;
    },
  };
}

export interface MountForgeAuthOptions<
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
> extends AuthHandlerOptions,
    ForgeAuthMiddlewareOptions<TUser, TSession> {
  /** Override `auth.config.basePath` (default: `'/api/auth'`). */
  readonly basePath?: string;
  /**
   * Automatically register `createForgeAuthMiddleware(auth)` globally on the `ForgeHttpApp`.
   * Default: `true`.
   */
  readonly registerMiddleware?: boolean;
  /** Optional middleware registration options (`tier`, `priority`, `name`). */
  readonly middlewareOptions?: ForgeMiddlewareRegistrationOptions;
}

/**
 * Mounts Sea Auth endpoints (`ALL ${basePath}` and `ALL ${basePath}/*path`) and optional
 * global session middleware onto a `ForgeHttpApp` following ForgeJS's native pattern.
 */
export function mountForgeAuth<
  TCtx extends ForgeContextLike = ForgeContextLike,
  TUser extends PublicUser = PublicUser,
  TSession extends PublicSession = PublicSession,
>(
  app: ForgeHttpAppLike<TCtx>,
  auth: AnySeaAuthEngine,
  options: MountForgeAuthOptions<TUser, TSession> = {}
): {
  readonly basePath: string;
  readonly handler: (ctx: TCtx) => Promise<Response>;
  readonly middleware: ForgeMiddleware<TCtx>;
  readonly strategy: ForgeAuthStrategy<TCtx, TUser, TSession>;
} {
  const rawBase = options.basePath ?? auth.config.basePath;
  const normalized = rawBase.startsWith('/')
    ? rawBase.replace(/\/+$/, '')
    : `/${rawBase.replace(/\/+$/, '')}`;

  if (normalized.length === 0 || normalized === '/') {
    throw new ForgeAuthError(
      'Sea Auth basePath in ForgeJS must be a non-root prefix such as "/api/auth".',
      { code: 'CONFIGURATION_ERROR', statusCode: 500, expose: false }
    );
  }

  const handler = createForgeAuthHandler<TCtx>(auth, options);
  const middleware = createForgeAuthMiddleware<TCtx, TUser, TSession>(auth, options);
  const strategy = createForgeSeaAuthStrategy<TCtx, TUser, TSession>(auth, options);

  if (options.registerMiddleware !== false) {
    app.use(middleware, options.middlewareOptions ?? { tier: 'global', name: 'sea-auth' });
  }

  app.all(`${normalized}/*path`, handler);
  app.all(normalized, handler);

  if (typeof app.registerProvider === 'function') {
    app.registerProvider(
      { token: SeaAuthForgeTokens.auth, useValue: auth },
      { export: true }
    );
  }

  return {
    basePath: normalized,
    handler,
    middleware,
    strategy,
  };
}

/**
 * Ergonomic alias for `mountForgeAuth`.
 */
export const forgeAuth = mountForgeAuth;

/* -------------------------------------------------------------------------- */
/* 5. ForgeJS Kernel Plugin Integration                                        */
/* -------------------------------------------------------------------------- */

export interface ForgePluginContextLike {
  registerProvider(
    provider: { readonly token: ForgeInjectionToken<unknown>; readonly useValue: unknown },
    options?: { readonly export?: boolean }
  ): void;
}

export interface ForgePluginLike<TConfig = Record<string, unknown>> {
  readonly name: string;
  readonly version: string;
  readonly forgeVersion: string;
  readonly capabilities: readonly string[];
  register(ctx: ForgePluginContextLike, config?: TConfig): void | Promise<void>;
  onReady?(ctx: ForgePluginContextLike): void | Promise<void>;
  onShutdown?(ctx: ForgePluginContextLike): void | Promise<void>;
}

export interface CreateForgeAuthPluginOptions {
  readonly name?: string;
  readonly version?: string;
  readonly forgeVersion?: string;
}

/**
 * Creates a `@forge-fr/core`-compatible `ForgePlugin` that registers the `SeaAuthEngine` in
 * ForgeJS's DI container (`SeaAuthForgeTokens.auth`) and binds `auth.init()` / `auth.destroy()`
 * to the kernel lifecycle.
 */
export function createForgeAuthPlugin(
  auth: AnySeaAuthEngine,
  options: CreateForgeAuthPluginOptions = {}
): ForgePluginLike {
  return Object.freeze({
    name: options.name ?? '@sea-auth/forge-fr',
    version: options.version ?? '0.1.0',
    forgeVersion: options.forgeVersion ?? '^0.1.0 || ^1.0.0-rc.1 || ^1.0.0',
    capabilities: ['di:register', 'lifecycle:hook'],
    register(ctx: ForgePluginContextLike): void {
      ctx.registerProvider(
        { token: SeaAuthForgeTokens.auth, useValue: auth },
        { export: true }
      );
    },
    async onReady(): Promise<void> {
      await auth.init();
    },
    async onShutdown(): Promise<void> {
      await auth.destroy();
    },
  });
}

/* -------------------------------------------------------------------------- */
/* 6. Route Protection & Authorization Guards                                  */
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

function buildRedirectResponse(ctx: ForgeContextLike, location: string): Response {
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

export interface RequireForgeAuthOptions<TCtx extends ForgeContextLike = ForgeContextLike> {
  /** Optional fallback `SeaAuthEngine` if `createForgeAuthMiddleware` was not registered globally. */
  readonly auth?: AnySeaAuthEngine;
  /** Optional relative path or trusted origin to redirect unauthenticated requests (`302`). */
  readonly redirectTo?: string;
  /** When `true`, throws `ForgeUnauthorizedError` instead of returning a `401` JSON `Response`. */
  readonly throwError?: boolean;
  /** Custom unauthorized response builder. */
  readonly onUnauthorized?: (ctx: TCtx) => Response | Promise<Response>;
}

/**
 * ForgeJS route guard requiring an authenticated user and valid session.
 */
export function requireForgeAuth<TCtx extends ForgeContextLike = ForgeContextLike>(
  options: RequireForgeAuthOptions<TCtx> = {}
): ForgeMiddleware<TCtx> {
  return async function seaAuthRequireForgeAuth(ctx: TCtx, next: ForgeMiddlewareNext) {
    let locals = getSeaAuth(ctx);
    if (!locals && options.auth) {
      const resolved = await resolveForgeRequestAuth(options.auth, ctx);
      locals = resolved.locals;
    }

    if (locals?.session && locals.user) {
      return next();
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
      throw new ForgeUnauthorizedError('Authentication is required.');
    }

    return buildJsonErrorResponse(401, 'AUTH_UNAUTHORIZED', 'Authentication is required.');
  };
}

export interface RequireForgeGuestOptions<TCtx extends ForgeContextLike = ForgeContextLike> {
  readonly auth?: AnySeaAuthEngine;
  /** Optional redirect target when an already-authenticated user visits a guest route. */
  readonly redirectTo?: string;
  readonly throwError?: boolean;
  readonly onAuthenticated?: (ctx: TCtx) => Response | Promise<Response>;
}

/**
 * ForgeJS route guard allowing only unauthenticated (guest) requests.
 */
export function requireForgeGuest<TCtx extends ForgeContextLike = ForgeContextLike>(
  options: RequireForgeGuestOptions<TCtx> = {}
): ForgeMiddleware<TCtx> {
  return async function seaAuthRequireForgeGuest(ctx: TCtx, next: ForgeMiddlewareNext) {
    let locals = getSeaAuth(ctx);
    if (!locals && options.auth) {
      const resolved = await resolveForgeRequestAuth(options.auth, ctx);
      locals = resolved.locals;
    }

    if (!locals?.session || !locals.user) {
      return next();
    }

    if (options.onAuthenticated) {
      return options.onAuthenticated(ctx);
    }

    if (options.redirectTo !== undefined) {
      const trustedOrigins =
        locals.auth.config.trustedOrigins ?? options.auth?.config.trustedOrigins ?? [];
      const safeLocation = validateRedirectUrl(options.redirectTo, trustedOrigins);
      return buildRedirectResponse(ctx, safeLocation);
    }

    if (options.throwError) {
      throw new ForgeForbiddenError('Guest access only.');
    }

    return buildJsonErrorResponse(403, 'AUTHZ_GUEST_ONLY', 'Guest access only.');
  };
}

export interface RequireForgeRolesOptions<TCtx extends ForgeContextLike = ForgeContextLike> {
  readonly auth?: AnySeaAuthEngine;
  /** Whether the user must hold `'any'` (default) or `'all'` of the specified roles. */
  readonly mode?: 'any' | 'all';
  readonly throwError?: boolean;
  readonly onUnauthorized?: (ctx: TCtx) => Response | Promise<Response>;
  readonly onForbidden?: (ctx: TCtx, missingRoles: readonly string[]) => Response | Promise<Response>;
}

/**
 * ForgeJS authorization guard enforcing role membership (`401` if unauthenticated, `403` if missing roles).
 */
export function requireForgeRoles<TCtx extends ForgeContextLike = ForgeContextLike>(
  roles: string | readonly string[],
  options: RequireForgeRolesOptions<TCtx> = {}
): ForgeMiddleware<TCtx> {
  const required = typeof roles === 'string' ? [roles] : [...roles];
  const mode = options.mode ?? 'any';

  return async function seaAuthRequireForgeRoles(ctx: TCtx, next: ForgeMiddlewareNext) {
    let locals = getSeaAuth(ctx);
    if (!locals && options.auth) {
      const resolved = await resolveForgeRequestAuth(options.auth, ctx);
      locals = resolved.locals;
    }

    if (!locals?.session || !locals.user || !locals.identity) {
      if (options.onUnauthorized) return options.onUnauthorized(ctx);
      if (options.throwError) throw new ForgeUnauthorizedError('Authentication is required.');
      return buildJsonErrorResponse(401, 'AUTH_UNAUTHORIZED', 'Authentication is required.');
    }

    const userRoles = locals.identity.roles;
    const allowed =
      mode === 'all'
        ? required.every((role) => userRoles.includes(role))
        : required.some((role) => userRoles.includes(role));

    if (allowed) {
      return next();
    }

    const missing = required.filter((role) => !userRoles.includes(role));
    if (options.onForbidden) {
      return options.onForbidden(ctx, missing);
    }
    if (options.throwError) {
      throw new ForgeForbiddenError(`Missing required role: ${required.join(', ')}.`);
    }
    return buildJsonErrorResponse(
      403,
      'AUTHZ_FORBIDDEN',
      `Missing required role: ${required.join(', ')}.`
    );
  };
}

export interface RequireForgePermissionsOptions<TCtx extends ForgeContextLike = ForgeContextLike> {
  readonly auth?: AnySeaAuthEngine;
  /** Whether the user must hold `'all'` (default) or `'any'` of the specified permissions. */
  readonly mode?: 'all' | 'any';
  readonly throwError?: boolean;
  /** Optional custom permission evaluator (e.g. delegating to `@sea-auth/rbac` `RbacEngine`). */
  readonly check?: (
    user: PublicUser,
    session: PublicSession,
    permission: string,
    ctx: TCtx
  ) => boolean | Promise<boolean>;
  readonly onUnauthorized?: (ctx: TCtx) => Response | Promise<Response>;
  readonly onForbidden?: (
    ctx: TCtx,
    missingPermissions: readonly string[]
  ) => Response | Promise<Response>;
}

function defaultPermissionMatch(
  identity: ForgeAuthIdentity,
  permission: string
): boolean {
  if (identity.roles.includes('admin') || identity.permissions.includes('*')) {
    return true;
  }
  if (identity.permissions.includes(permission)) {
    return true;
  }
  const [resource] = permission.split(':');
  if (resource && identity.permissions.includes(`${resource}:*`)) {
    return true;
  }
  return false;
}

/**
 * ForgeJS authorization guard enforcing granular permissions (`401` if unauthenticated, `403` if forbidden).
 */
export function requireForgePermissions<TCtx extends ForgeContextLike = ForgeContextLike>(
  permissions: string | readonly string[],
  options: RequireForgePermissionsOptions<TCtx> = {}
): ForgeMiddleware<TCtx> {
  const required = typeof permissions === 'string' ? [permissions] : [...permissions];
  const mode = options.mode ?? 'all';

  return async function seaAuthRequireForgePermissions(ctx: TCtx, next: ForgeMiddlewareNext) {
    let locals = getSeaAuth(ctx);
    if (!locals && options.auth) {
      const resolved = await resolveForgeRequestAuth(options.auth, ctx);
      locals = resolved.locals;
    }

    if (!locals?.session || !locals.user || !locals.identity) {
      if (options.onUnauthorized) return options.onUnauthorized(ctx);
      if (options.throwError) throw new ForgeUnauthorizedError('Authentication is required.');
      return buildJsonErrorResponse(401, 'AUTH_UNAUTHORIZED', 'Authentication is required.');
    }

    const { user, session, identity } = locals;
    const missing: string[] = [];

    for (const perm of required) {
      const granted = options.check
        ? await options.check(user, session, perm, ctx)
        : defaultPermissionMatch(identity, perm);
      if (!granted) {
        missing.push(perm);
      }
    }

    const allowed =
      mode === 'any' ? missing.length < required.length : missing.length === 0;

    if (allowed) {
      return next();
    }

    if (options.onForbidden) {
      return options.onForbidden(ctx, missing);
    }
    if (options.throwError) {
      throw new ForgeForbiddenError(`Missing required permission: ${missing.join(', ')}.`);
    }
    return buildJsonErrorResponse(
      403,
      'AUTHZ_FORBIDDEN',
      `Missing required permission: ${missing.join(', ')}.`
    );
  };
}

/**
 * Singular aliases for `requireForgeRoles` and `requireForgePermissions`.
 */
export const requireForgeRole = requireForgeRoles;
export const requireForgePermission = requireForgePermissions;

