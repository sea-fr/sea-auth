import { type AnySeaAuthEngine, type AuthHandlerOptions } from '@sea-auth/http';
import { type PublicSession, type PublicUser } from 'sea-auth';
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
export declare class SvelteKitAuthHttpError extends Error {
    readonly status: number;
    readonly body: {
        readonly message: string;
        readonly code: string;
    };
    constructor(status: number, code: string, message: string);
}
export declare class SvelteKitAuthRedirect extends Error {
    readonly status: number;
    readonly location: string;
    constructor(status: number, location: string);
}
/**
 * Creates a native SvelteKit `Handle` composable with `sequence()` from `@sveltejs/kit/hooks`.
 *
 * - Populates `event.locals.auth`, `event.locals.session`, and `event.locals.user` on every request.
 * - Automatically intercepts `auth.config.basePath` endpoints (unless `mountRoutes: false`).
 * - Appends sliding-session `Set-Cookie` headers onto responses transparently.
 */
export declare function createSvelteKitHandle(auth: AnySeaAuthEngine, options?: SvelteKitHandleOptions): SvelteKitHandle;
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
export declare function createSvelteKitAuthEndpoint(auth: AnySeaAuthEngine, options?: AuthHandlerOptions): SvelteKitEndpointHandlers;
export interface RequireSvelteKitSessionOptions {
    readonly redirectTo?: string;
    /** Optional `redirect` imported from `@sveltejs/kit`. */
    readonly redirect?: (status: 302 | 303 | 307, location: string) => never;
    /** Optional `error` imported from `@sveltejs/kit`. */
    readonly error?: (status: number, body: {
        message: string;
        code?: string;
    }) => never;
}
/**
 * Enforces an authenticated Sea Auth session inside SvelteKit `load` functions, form actions, or endpoints.
 */
export declare function requireSvelteKitSession(event: Pick<SvelteKitRequestEventLike, 'locals'>, options?: RequireSvelteKitSessionOptions): {
    readonly session: PublicSession;
    readonly user: PublicUser;
};
//# sourceMappingURL=index.d.ts.map