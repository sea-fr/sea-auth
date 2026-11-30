import { type AnySeaAuthEngine, type AuthHandlerOptions, type SeaAuthLocalsContext } from '@sea-auth/http';
import { type PublicSession, type PublicUser } from 'sea-auth';
export interface ElysiaSetLike {
    headers: Record<string, string | string[] | number | undefined>;
    status?: number | string;
}
export interface ElysiaContextLike {
    readonly request: Request;
    readonly set: ElysiaSetLike;
    readonly seaAuth?: SeaAuthLocalsContext;
    readonly session?: PublicSession | null;
    readonly user?: PublicUser | null;
}
export interface ElysiaDerivedAuth {
    readonly seaAuth: SeaAuthLocalsContext;
    readonly session: PublicSession | null;
    readonly user: PublicUser | null;
}
/**
 * Elysia route handler for `.all('/api/auth/*', createElysiaAuthHandler(auth))`
 * and `.all('/api/auth', createElysiaAuthHandler(auth))`.
 */
export declare function createElysiaAuthHandler(auth: AnySeaAuthEngine, options?: AuthHandlerOptions): (context: {
    readonly request: Request;
}) => Promise<Response>;
/**
 * Elysia `.derive()` resolver attaching verified `{ seaAuth, session, user }` onto request context
 * and forwarding sliding-session `Set-Cookie` headers onto `set.headers`.
 */
export declare function createElysiaAuthDerive(auth: AnySeaAuthEngine, options?: {
    readonly trustProxy?: boolean;
}): (context: {
    readonly request: Request;
    readonly set: ElysiaSetLike;
}) => Promise<ElysiaDerivedAuth>;
export interface RequireElysiaAuthOptions {
    /** Optional relative path or trusted origin for browser redirect instead of 401 JSON. */
    readonly redirectTo?: string;
}
/**
 * Elysia `beforeHandle` guard returning a 401 JSON `Response` (or validated 302 redirect)
 * when the derived session is absent.
 */
export declare function requireElysiaAuth(options?: RequireElysiaAuthOptions): (context: ElysiaContextLike) => Response | undefined;
/**
 * Convenience bundle pairing `basePath`, `handler`, `derive`, and `requireAuth` for Elysia apps.
 */
export declare function createElysiaAuthPlugin(auth: AnySeaAuthEngine, options?: AuthHandlerOptions): {
    basePath: string;
    handler: (context: {
        readonly request: Request;
    }) => Promise<Response>;
    derive: (context: {
        readonly request: Request;
        readonly set: ElysiaSetLike;
    }) => Promise<ElysiaDerivedAuth>;
    requireAuth: typeof requireElysiaAuth;
};
//# sourceMappingURL=index.d.ts.map