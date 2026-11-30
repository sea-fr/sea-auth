import { type AnySeaAuthEngine, type AuthHandlerOptions, type SeaAuthLocalsContext } from '@sea-auth/http';
import { type PublicSession, type PublicUser } from 'sea-auth';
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
    header(name: string, value: string, options?: {
        append?: boolean;
    }): void;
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
export declare function createHonoAuthMiddleware(auth: AnySeaAuthEngine, options?: {
    readonly trustProxy?: boolean;
}): HonoMiddlewareHandler;
/**
 * Hono route handler mounting all Sea Auth REST & plugin endpoints directly via Web Standard `Request`/`Response`.
 */
export declare function createHonoAuthHandler(auth: AnySeaAuthEngine, options?: AuthHandlerOptions): HonoRouteHandler;
export interface RequireHonoAuthOptions {
    /** Optional relative path or trusted origin for browser redirect instead of 401 JSON. */
    readonly redirectTo?: string;
}
/**
 * Hono route guard requiring an authenticated session populated by `createHonoAuthMiddleware`.
 */
export declare function requireHonoAuth(options?: RequireHonoAuthOptions): HonoMiddlewareHandler;
//# sourceMappingURL=index.d.ts.map