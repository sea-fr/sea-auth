import { type AnySeaAuthEngine, type AuthHandlerOptions, type ResolvedRequestAuth, type SeaAuthLocalsContext } from '@sea-auth/http';
import { type PublicSession, type PublicUser } from 'sea-auth';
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
export declare function createForgeContextKey<T>(description: string): ForgeContextKey<T>;
/**
 * DI InjectionToken contract compatible with `@forge-fr/core` `createToken<T>()`.
 */
export interface ForgeInjectionToken<T> {
    readonly id: symbol;
    readonly description: string;
    readonly __type?: T;
}
export declare function createForgeToken<T>(description: string): ForgeInjectionToken<T>;
export type ForgeRedirectStatusCode = 301 | 302 | 303 | 307 | 308;
export interface ForgeResponseHelperInit {
    readonly status?: number;
    readonly headers?: HeadersInit;
}
/**
 * Structural contract matching `@forge-fr/http`'s `ForgeContext`.
 * Supports custom user & session generics without any unsafe `any` usage.
 */
export interface ForgeContextLike<TParams extends Readonly<Record<string, string>> = Readonly<Record<string, string>>, TQuery extends Readonly<Record<string, string>> = Readonly<Record<string, string>>> {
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
export type ForgeRouteHandlerResult = Response | Record<string, unknown> | readonly unknown[] | string | number | boolean | null | void;
export type ForgeMiddlewareNext = () => Promise<Response>;
export type ForgeMiddleware<TCtx extends ForgeContextLike = ForgeContextLike> = (ctx: TCtx, next: ForgeMiddlewareNext) => Promise<Response | void> | Response | void;
export type ForgeRouteHandler<TCtx extends ForgeContextLike = ForgeContextLike> = (ctx: TCtx) => Promise<ForgeRouteHandlerResult> | ForgeRouteHandlerResult;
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
    use(middleware: ForgeMiddleware<TCtx>, options?: ForgeMiddlewareRegistrationOptions): unknown;
    all(path: string, handler: ForgeRouteHandler<TCtx>): unknown;
    registerProvider?(provider: {
        readonly token: ForgeInjectionToken<unknown>;
        readonly useValue: unknown;
    }, options?: {
        readonly export?: boolean;
    }): unknown;
}
/**
 * Structural contract matching `@forge-fr/auth`'s `AuthIdentity`.
 */
export interface ForgeAuthIdentity<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession> {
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
export interface ForgeAuthStrategy<TCtx extends ForgeContextLike = ForgeContextLike, TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession> {
    readonly name: string;
    authenticate(ctx: TCtx): Promise<ForgeAuthIdentity<TUser, TSession> | null>;
}
export interface ForgeErrorDetails {
    readonly code?: string;
    readonly statusCode?: number;
    readonly expose?: boolean;
    readonly details?: Readonly<Record<string, unknown>>;
    readonly cause?: unknown;
}
export declare class ForgeAuthError extends Error {
    readonly code: string;
    readonly statusCode: number;
    readonly expose: boolean;
    readonly details?: Readonly<Record<string, unknown>>;
    readonly timestamp: string;
    constructor(message: string, options?: ForgeErrorDetails);
    toPublicJSON(options?: {
        readonly requestId?: string;
    }): {
        readonly error: {
            readonly code: string;
            readonly message: string;
            readonly requestId?: string;
            readonly details?: Readonly<Record<string, unknown>>;
        };
    };
}
export declare class ForgeUnauthorizedError extends ForgeAuthError {
    constructor(message?: string, options?: Omit<ForgeErrorDetails, 'statusCode'>);
}
export declare class ForgeForbiddenError extends ForgeAuthError {
    constructor(message?: string, options?: Omit<ForgeErrorDetails, 'statusCode'>);
}
export interface SeaAuthForgeLocals<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession> extends SeaAuthLocalsContext {
    readonly session: TSession | null;
    readonly user: TUser | null;
    readonly identity: ForgeAuthIdentity<TUser, TSession> | null;
}
export declare const SeaAuthContextKey: ForgeContextKey<SeaAuthForgeLocals>;
export declare const SeaAuthUserKey: ForgeContextKey<PublicUser | null>;
export declare const SeaAuthSessionKey: ForgeContextKey<PublicSession | null>;
/**
 * Matches `@forge-fr/auth`'s `AuthIdentityKey` description (`auth.identity`).
 */
export declare const ForgeAuthIdentityKey: ForgeContextKey<ForgeAuthIdentity>;
export declare const SeaAuthForgeTokens: Readonly<{
    auth: ForgeInjectionToken<AnySeaAuthEngine>;
}>;
/**
 * Builds an immutable `@forge-fr/auth`-compatible `AuthIdentity` from a verified Sea Auth user & session.
 */
export declare function buildForgeAuthIdentity<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession>(user: TUser, session: TSession): ForgeAuthIdentity<TUser, TSession>;
/**
 * Stores verified Sea Auth state and `@forge-fr/auth` `AuthIdentity` onto a `ForgeContext`.
 */
export declare function setSeaAuthContext<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession>(ctx: ForgeContextLike, locals: SeaAuthForgeLocals<TUser, TSession>, identityKey?: ForgeContextKey<ForgeAuthIdentity>): void;
/**
 * Reads the resolved `SeaAuthForgeLocals` from a `ForgeContext` if present.
 */
export declare function getSeaAuth<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession>(ctx: ForgeContextLike): SeaAuthForgeLocals<TUser, TSession> | undefined;
/**
 * Reads the authenticated `PublicUser` from a `ForgeContext`, or `null` if unauthenticated.
 */
export declare function getSeaUser<TUser extends PublicUser = PublicUser>(ctx: ForgeContextLike): TUser | null;
/**
 * Reads the active `PublicSession` from a `ForgeContext`, or `null` if unauthenticated.
 */
export declare function getSeaSession<TSession extends PublicSession = PublicSession>(ctx: ForgeContextLike): TSession | null;
/**
 * Reads the `@forge-fr/auth`-compatible `AuthIdentity` from a `ForgeContext`.
 */
export declare function getForgeIdentity<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession>(ctx: ForgeContextLike, identityKey?: ForgeContextKey<ForgeAuthIdentity>): ForgeAuthIdentity<TUser, TSession> | undefined;
/**
 * Synchronously returns the authenticated `{ user, session, identity, auth }` from `ctx`,
 * or throws `ForgeUnauthorizedError` (`401`) if unauthenticated.
 */
export declare function requireSeaAuth<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession>(ctx: ForgeContextLike): {
    readonly auth: AnySeaAuthEngine;
    readonly user: TUser;
    readonly session: TSession;
    readonly identity: ForgeAuthIdentity<TUser, TSession>;
};
/**
 * Resolves the Sea Auth session for a `ForgeContext` at most once per underlying `Request`.
 */
export declare function resolveForgeRequestAuth<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession>(auth: AnySeaAuthEngine, ctx: ForgeContextLike, options?: {
    readonly trustProxy?: boolean;
    readonly identityKey?: ForgeContextKey<ForgeAuthIdentity>;
    readonly mapIdentity?: (user: TUser, session: TSession) => ForgeAuthIdentity<TUser, TSession>;
}): Promise<{
    readonly locals: SeaAuthForgeLocals<TUser, TSession>;
    readonly resolved: ResolvedRequestAuth;
}>;
export interface ForgeAuthMiddlewareOptions<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession> {
    readonly trustProxy?: boolean;
    /**
     * Optional custom `@forge-fr/auth` `AuthIdentityKey` so `getAuth(ctx)` and
     * `@forge-fr/authorization` middlewares read the same symbol instance if imported from `@forge-fr/auth`.
     */
    readonly identityKey?: ForgeContextKey<ForgeAuthIdentity>;
    readonly mapIdentity?: (user: TUser, session: TSession) => ForgeAuthIdentity<TUser, TSession>;
}
/**
 * Creates a native ForgeJS `ForgeRouteHandler` mounting all Sea Auth REST & plugin endpoints.
 */
export declare function createForgeAuthHandler<TCtx extends ForgeContextLike = ForgeContextLike>(auth: AnySeaAuthEngine, options?: AuthHandlerOptions): (ctx: TCtx) => Promise<Response>;
/**
 * Creates a ForgeJS `ForgeMiddleware` that resolves the verified Sea Auth session once per request,
 * populates `SeaAuthContextKey`, `SeaAuthUserKey`, `SeaAuthSessionKey`, and `ForgeAuthIdentityKey`,
 * and forwards sliding-session `Set-Cookie` headers onto the response.
 */
export declare function createForgeAuthMiddleware<TCtx extends ForgeContextLike = ForgeContextLike, TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession>(auth: AnySeaAuthEngine, options?: ForgeAuthMiddlewareOptions<TUser, TSession>): ForgeMiddleware<TCtx>;
export interface ForgeSeaAuthStrategyOptions<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession> extends ForgeAuthMiddlewareOptions<TUser, TSession> {
    readonly name?: string;
}
/**
 * Creates an `@forge-fr/auth`-compatible `AuthStrategy` (`{ name: 'sea_auth', authenticate(ctx) }`)
 * so Sea Auth can be plugged directly into ForgeJS's `createAuthMiddleware({ strategies: [...] })`.
 */
export declare function createForgeSeaAuthStrategy<TCtx extends ForgeContextLike = ForgeContextLike, TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession>(auth: AnySeaAuthEngine, options?: ForgeSeaAuthStrategyOptions<TUser, TSession>): ForgeAuthStrategy<TCtx, TUser, TSession>;
export interface MountForgeAuthOptions<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession> extends AuthHandlerOptions, ForgeAuthMiddlewareOptions<TUser, TSession> {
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
export declare function mountForgeAuth<TCtx extends ForgeContextLike = ForgeContextLike, TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession>(app: ForgeHttpAppLike<TCtx>, auth: AnySeaAuthEngine, options?: MountForgeAuthOptions<TUser, TSession>): {
    readonly basePath: string;
    readonly handler: (ctx: TCtx) => Promise<Response>;
    readonly middleware: ForgeMiddleware<TCtx>;
    readonly strategy: ForgeAuthStrategy<TCtx, TUser, TSession>;
};
/**
 * Ergonomic alias for `mountForgeAuth`.
 */
export declare const forgeAuth: typeof mountForgeAuth;
export interface ForgePluginContextLike {
    registerProvider(provider: {
        readonly token: ForgeInjectionToken<unknown>;
        readonly useValue: unknown;
    }, options?: {
        readonly export?: boolean;
    }): void;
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
export declare function createForgeAuthPlugin(auth: AnySeaAuthEngine, options?: CreateForgeAuthPluginOptions): ForgePluginLike;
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
export declare function requireForgeAuth<TCtx extends ForgeContextLike = ForgeContextLike>(options?: RequireForgeAuthOptions<TCtx>): ForgeMiddleware<TCtx>;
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
export declare function requireForgeGuest<TCtx extends ForgeContextLike = ForgeContextLike>(options?: RequireForgeGuestOptions<TCtx>): ForgeMiddleware<TCtx>;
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
export declare function requireForgeRoles<TCtx extends ForgeContextLike = ForgeContextLike>(roles: string | readonly string[], options?: RequireForgeRolesOptions<TCtx>): ForgeMiddleware<TCtx>;
export interface RequireForgePermissionsOptions<TCtx extends ForgeContextLike = ForgeContextLike> {
    readonly auth?: AnySeaAuthEngine;
    /** Whether the user must hold `'all'` (default) or `'any'` of the specified permissions. */
    readonly mode?: 'all' | 'any';
    readonly throwError?: boolean;
    /** Optional custom permission evaluator (e.g. delegating to `@sea-auth/rbac` `RbacEngine`). */
    readonly check?: (user: PublicUser, session: PublicSession, permission: string, ctx: TCtx) => boolean | Promise<boolean>;
    readonly onUnauthorized?: (ctx: TCtx) => Response | Promise<Response>;
    readonly onForbidden?: (ctx: TCtx, missingPermissions: readonly string[]) => Response | Promise<Response>;
}
/**
 * ForgeJS authorization guard enforcing granular permissions (`401` if unauthenticated, `403` if forbidden).
 */
export declare function requireForgePermissions<TCtx extends ForgeContextLike = ForgeContextLike>(permissions: string | readonly string[], options?: RequireForgePermissionsOptions<TCtx>): ForgeMiddleware<TCtx>;
/**
 * Singular aliases for `requireForgeRoles` and `requireForgePermissions`.
 */
export declare const requireForgeRole: typeof requireForgeRoles;
export declare const requireForgePermission: typeof requireForgePermissions;
//# sourceMappingURL=index.d.ts.map