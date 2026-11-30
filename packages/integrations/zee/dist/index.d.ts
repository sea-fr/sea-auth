import { type AnySeaAuthEngine, type AuthHandlerOptions, type ResolvedRequestAuth, type SeaAuthLocalsContext } from '@sea-auth/http';
import { type PublicSession, type PublicUser } from 'sea-auth';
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
    set(options: ZeeCookieOptions & {
        readonly value?: T;
    }): void;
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
export interface SeaAuthZeeLocals<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession> extends SeaAuthLocalsContext {
    readonly user: ZeeAuthUser<TUser> | null;
    readonly session: TSession | null;
}
export interface ZeeDerivedAuth<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession> {
    readonly seaAuth: SeaAuthZeeLocals<TUser, TSession>;
    readonly user: ZeeAuthUser<TUser> | null;
    readonly session: TSession | null;
}
/**
 * Structural contract matching `@zee-js/zee`'s `ZeeContext`.
 */
export interface ZeeContextLike<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession> {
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
    readonly beforeHandle?: ((ctx: TCtx) => Promise<Response | void> | Response | void) | readonly ((ctx: TCtx) => Promise<Response | void> | Response | void)[];
    readonly resolve?: (ctx: TCtx) => Promise<Record<string, unknown> | Response> | Record<string, unknown> | Response;
}
/**
 * Structural contract matching `@zee-js/zee`'s `Zee` application instance.
 */
export interface ZeeAppLike<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession> {
    decorate?(key: string, value: unknown): unknown;
    all(path: string, handler: (ctx: ZeeContextLike<TUser, TSession>) => Promise<Response> | Response): unknown;
    derive?(fn: (ctx: ZeeContextLike<TUser, TSession>) => Promise<ZeeDerivedAuth<TUser, TSession>>, options?: {
        readonly scope?: ZeeHookScope;
    }): unknown;
    onAfterHandle?(fn: (ctx: ZeeContextLike<TUser, TSession> & {
        readonly response?: unknown;
    }) => Promise<unknown> | unknown, options?: {
        readonly scope?: ZeeHookScope;
    }): unknown;
    onMapResponse?(fn: (ctx: ZeeContextLike<TUser, TSession> & {
        readonly response?: unknown;
    }) => Promise<Response | void> | Response | void, options?: {
        readonly scope?: ZeeHookScope;
    }): unknown;
    macro?(definitions: Record<string, unknown>): unknown;
    onStart?(fn: () => Promise<void> | void): unknown;
    onStop?(fn: () => Promise<void> | void): unknown;
}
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
export declare class ZeeAuthError extends Error {
    readonly status: number;
    readonly code: string;
    readonly expose: boolean;
    readonly details?: unknown;
    readonly headers: Record<string, string> | undefined;
    constructor(message: string, options?: ZeeErrorOptions);
}
export declare class ZeeUnauthorizedError extends ZeeAuthError {
    constructor(message?: string, options?: ZeeErrorOptions);
}
export declare class ZeeForbiddenError extends ZeeAuthError {
    constructor(message?: string, options?: ZeeErrorOptions);
}
/**
 * Augments a `PublicUser` with top-level `roles` and `permissions` arrays extracted from
 * `user.metadata` / `session.metadata` so `@zee-js/auth` RBAC helpers work out of the box.
 */
export declare function enrichZeeUser<TUser extends PublicUser = PublicUser>(user: TUser, session: PublicSession | null): ZeeAuthUser<TUser>;
/**
 * Resolves the verified Sea Auth session for a Zee request at most once per `Request`.
 */
export declare function resolveZeeAuth<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession>(ctx: {
    readonly request: Request;
    readonly set?: ZeeSetContext;
}, auth: AnySeaAuthEngine, options?: {
    readonly trustProxy?: boolean;
}): Promise<{
    readonly locals: SeaAuthZeeLocals<TUser, TSession>;
    readonly resolved: ResolvedRequestAuth;
}>;
/**
 * Reads the resolved `SeaAuthZeeLocals` from a `ZeeContext` or request cache.
 */
export declare function getZeeAuth<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession>(ctx: ZeeContextLike<TUser, TSession>): SeaAuthZeeLocals<TUser, TSession> | undefined;
/**
 * Reads the authenticated `ZeeAuthUser` from a `ZeeContext`, or `null` if unauthenticated.
 */
export declare function getZeeUser<TUser extends PublicUser = PublicUser>(ctx: ZeeContextLike<TUser>): ZeeAuthUser<TUser> | null;
/**
 * Reads the active `PublicSession` from a `ZeeContext`, or `null` if unauthenticated.
 */
export declare function getZeeSession<TSession extends PublicSession = PublicSession>(ctx: ZeeContextLike<PublicUser, TSession>): TSession | null;
/**
 * Creates a Zee route handler mounting all Sea Auth REST & plugin endpoints
 * on `.all('/api/auth', handler)` and `.all('/api/auth/*', handler)`.
 */
export declare function createZeeAuthHandler(auth: AnySeaAuthEngine, options?: AuthHandlerOptions): (ctx: {
    readonly request: Request;
}) => Promise<Response>;
/**
 * Creates a Zee `.derive()` callback returning `{ seaAuth, user, session }` with
 * per-request memoization and sliding-session `Set-Cookie` propagation.
 */
export declare function createZeeAuthDerive<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession>(auth: AnySeaAuthEngine, options?: {
    readonly trustProxy?: boolean;
}): (ctx: {
    readonly request: Request;
    readonly set: ZeeSetContext;
}) => Promise<ZeeDerivedAuth<TUser, TSession>>;
export interface RequireZeeAuthOptions<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession> {
    /** Optional fallback `SeaAuthEngine` if `.derive()` was not registered globally. */
    readonly auth?: AnySeaAuthEngine;
    /** Optional relative path or trusted origin for browser redirect (`302`). */
    readonly redirectTo?: string;
    /** When `true`, throws `ZeeUnauthorizedError` instead of returning a `401` JSON `Response`. */
    readonly throwError?: boolean;
    /** Custom unauthorized response callback. */
    readonly onUnauthorized?: (ctx: ZeeContextLike<TUser, TSession>) => Response | Promise<Response>;
}
/**
 * Zee `beforeHandle` guard requiring an authenticated user and valid session.
 */
export declare function requireZeeAuth<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession>(options?: RequireZeeAuthOptions<TUser, TSession>): (ctx: ZeeContextLike<TUser, TSession>) => Promise<Response | undefined>;
export interface RequireZeeGuestOptions<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession> {
    readonly auth?: AnySeaAuthEngine;
    readonly redirectTo?: string;
    readonly throwError?: boolean;
    readonly onAuthenticated?: (ctx: ZeeContextLike<TUser, TSession>) => Response | Promise<Response>;
}
/**
 * Zee `beforeHandle` guard allowing only unauthenticated (guest) requests.
 */
export declare function requireZeeGuest<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession>(options?: RequireZeeGuestOptions<TUser, TSession>): (ctx: ZeeContextLike<TUser, TSession>) => Promise<Response | undefined>;
export interface RequireZeeRolesOptions<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession> {
    readonly auth?: AnySeaAuthEngine;
    readonly mode?: 'any' | 'all';
    readonly throwError?: boolean;
    readonly onUnauthorized?: (ctx: ZeeContextLike<TUser, TSession>) => Response | Promise<Response>;
    readonly onForbidden?: (ctx: ZeeContextLike<TUser, TSession>, missingRoles: readonly string[]) => Response | Promise<Response>;
}
/**
 * Zee `beforeHandle` authorization guard checking user roles (`401` if unauthenticated, `403` if missing role).
 */
export declare function requireZeeRoles<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession>(roles: string | readonly string[], options?: RequireZeeRolesOptions<TUser, TSession>): (ctx: ZeeContextLike<TUser, TSession>) => Promise<Response | undefined>;
export interface RequireZeePermissionsOptions<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession> {
    readonly auth?: AnySeaAuthEngine;
    readonly mode?: 'all' | 'any';
    readonly throwError?: boolean;
    readonly check?: (user: ZeeAuthUser<TUser>, session: TSession, permission: string, ctx: ZeeContextLike<TUser, TSession>) => boolean | Promise<boolean>;
    readonly onUnauthorized?: (ctx: ZeeContextLike<TUser, TSession>) => Response | Promise<Response>;
    readonly onForbidden?: (ctx: ZeeContextLike<TUser, TSession>, missingPermissions: readonly string[]) => Response | Promise<Response>;
}
/**
 * Zee `beforeHandle` authorization guard checking granular permissions (`401` if unauthenticated, `403` if forbidden).
 */
export declare function requireZeePermissions<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession>(permissions: string | readonly string[], options?: RequireZeePermissionsOptions<TUser, TSession>): (ctx: ZeeContextLike<TUser, TSession>) => Promise<Response | undefined>;
/**
 * Singular aliases for `requireZeeRoles` and `requireZeePermissions`.
 */
export declare const requireZeeRole: typeof requireZeeRoles;
export declare const requireZeePermission: typeof requireZeePermissions;
export interface ZeeSeaAuthPluginOptions extends AuthHandlerOptions {
    /** Override `auth.config.basePath` (default: `'/api/auth'`). */
    readonly basePath?: string;
    /** Hook propagation scope in Zee (`'global'` default so routes in parent app receive `{ user, session, seaAuth }`). */
    readonly scope?: ZeeHookScope;
    /** Optional deterministic seed for Zee's `computePluginKey(name, seed)` deduplication. */
    readonly seed?: unknown;
}
export interface ZeeSeaAuthPlugin<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession> {
    /** Native `@zee-js/zee` `isZeePlugin()` brand. */
    readonly '~zeePlugin': true;
    readonly name: string;
    readonly seed: unknown;
    readonly basePath: string;
    readonly handler: (ctx: {
        readonly request: Request;
    }) => Promise<Response>;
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
export declare function createZeeAuthPlugin<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession>(auth: AnySeaAuthEngine, options?: ZeeSeaAuthPluginOptions): ZeeSeaAuthPlugin<TUser, TSession>;
/**
 * Primary ergonomic plugin factory for Zee (`app.use(zeeSeaAuth(auth))`).
 */
export declare const zeeSeaAuth: typeof createZeeAuthPlugin;
export declare const zeeAuth: typeof createZeeAuthPlugin;
//# sourceMappingURL=index.d.ts.map