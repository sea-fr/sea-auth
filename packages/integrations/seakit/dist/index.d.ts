import { type AnySeaAuthEngine, type AuthHandlerOptions, type SeaAuthLocalsContext } from '@sea-auth/http';
import { type PublicSession, type PublicUser } from 'sea-auth';
/**
 * Structural Seakit `Cookies` contract audited directly from `@sea/server/kit` (`budhijokos/sea`).
 */
export interface SeakitCookies {
    get(name: string): string | undefined;
    getAll(): Array<{
        name: string;
        value: string;
    }>;
    set(name: string, value: string, opts?: {
        path?: string;
        domain?: string;
        maxAge?: number;
        expires?: Date;
        httpOnly?: boolean;
        secure?: boolean;
        sameSite?: 'strict' | 'lax' | 'none' | boolean;
        partitioned?: boolean;
        priority?: 'low' | 'medium' | 'high';
    }): void;
    delete(name: string, opts?: {
        path?: string;
        domain?: string;
    }): void;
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
export interface SeakitRequestEvent<TParams extends Record<string, string> = Record<string, string>, TRouteId extends string | null = string | null> {
    readonly request: Request;
    readonly url: URL;
    readonly params: TParams;
    readonly route: {
        readonly id: TRouteId;
    };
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
    readonly body: {
        readonly message: string;
        readonly code?: string;
    };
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
    readonly error?: (status: number, body: string | {
        message: string;
        code?: string;
    }) => never;
}
export interface RequirePermissionOptions {
    /** When `true`, returns a Seakit `ActionFailure` (`{ status: 403, data }`) instead of throwing `HttpError`. */
    readonly asActionFailure?: boolean;
    /** Optional Seakit `error` helper from `@sea/kit` / `@sea/server/kit`. */
    readonly error?: (status: number, body: string | {
        message: string;
        code?: string;
    }) => never;
    /** Optional Seakit `fail` helper from `@sea/kit` / `@sea/server/kit`. */
    readonly fail?: <T>(status: number, data: T) => SeakitActionFailureLike<T>;
    /** Custom permission evaluator; defaults to checking `user.metadata.permissions` / `user.metadata.roles`. */
    readonly check?: (user: PublicUser, session: PublicSession, permission: string) => boolean | Promise<boolean>;
}
/**
 * Default Seakit-compatible `HttpError` shape recognized by `createSeaHandler()`.
 */
export declare class SeakitAuthHttpError extends Error implements SeakitHttpErrorLike {
    readonly status: number;
    readonly body: {
        readonly message: string;
        readonly code?: string;
    };
    constructor(status: number, message: string, code?: string);
}
/**
 * Default Seakit-compatible `Redirect` shape recognized by `createSeaHandler()`.
 */
export declare class SeakitAuthRedirect implements SeakitRedirectLike {
    readonly status: 302 | 303 | 307;
    readonly location: string;
    constructor(status: 302 | 303 | 307, location: string);
}
/**
 * Creates a native Seakit `Handle` composable with `sequence()` in `hooks.server.ts`.
 * Resolves the verified session onto `event.locals.session`, `event.locals.user`, and `event.locals.auth`,
 * handles sliding session cookie refresh, and optionally serves `auth.config.basePath` endpoints.
 */
export declare function createSeaAuthHandle(auth: AnySeaAuthEngine, options?: SeakitHandleOptions): SeakitHandle;
/**
 * Creates a native Seakit `ServerRouteModule` (`{ GET, POST, PUT, PATCH, DELETE, OPTIONS }`)
 * for mounting on `/api/auth/[...all]/+server.ts`.
 */
export declare function createSeaAuthEndpoint(auth: AnySeaAuthEngine, options?: AuthHandlerOptions): SeakitServerRouteModule;
/**
 * Enforces an authenticated session inside Seakit `load`, `actions`, or `+server.ts` endpoints.
 * Throws a Seakit `Redirect` when `redirectTo` is specified (validated against open-redirect),
 * or a Seakit `HttpError(401)` otherwise.
 */
export declare function requireSession(event: SeakitRequestEvent, options?: RequireSessionOptions): {
    readonly session: PublicSession;
    readonly user: PublicUser;
};
/**
 * Enforces an authenticated session plus a granular permission check inside Seakit loaders,
 * form actions (`asActionFailure: true`), or API endpoints (`403 Forbidden`).
 */
export declare function requirePermission(event: SeakitRequestEvent, permission: string, options?: RequirePermissionOptions): Promise<{
    readonly session: PublicSession;
    readonly user: PublicUser;
} | SeakitActionFailureLike<{
    readonly code: string;
    readonly message: string;
}>>;
//# sourceMappingURL=index.d.ts.map