import { type AnySeaAuthEngine, type AuthHandlerOptions, type ResolvedRequestAuth } from '@sea-auth/http';
import { type HeadersInput, type PublicSession, type PublicUser } from 'sea-auth';
export type NextRouteMethodHandler = (request: Request, context?: unknown) => Promise<Response>;
export interface NextRouteHandlers {
    readonly GET: NextRouteMethodHandler;
    readonly POST: NextRouteMethodHandler;
    readonly PUT: NextRouteMethodHandler;
    readonly PATCH: NextRouteMethodHandler;
    readonly DELETE: NextRouteMethodHandler;
}
export type NextHeadersSource = HeadersInput | Promise<HeadersInput> | (() => HeadersInput | Promise<HeadersInput>);
export declare class NextAuthUnauthorizedError extends Error {
    readonly status = 401;
    readonly code = "AUTH_UNAUTHORIZED";
    constructor(message?: string);
}
export declare class NextAuthRedirectError extends Error {
    readonly status = 302;
    readonly location: string;
    constructor(location: string);
}
/**
 * Creates Next.js App Router route handlers (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`)
 * for `app/api/auth/[...all]/route.ts`.
 */
export declare function createNextRouteHandler(auth: AnySeaAuthEngine, options?: AuthHandlerOptions): NextRouteHandlers;
/**
 * Verifies the active Sea Auth session directly against the Data Access Layer (DAL)
 * inside Next.js Server Components, Route Handlers, or Server Actions.
 *
 * Accepts `headers()` from `next/headers` (compatible with both Next.js 14 sync and Next.js 15+ async `headers()`).
 * Always performs real server-side session lookup rather than trusting middleware headers alone.
 */
export declare function getServerSession(auth: AnySeaAuthEngine, headersSource: NextHeadersSource, options?: {
    readonly trustProxy?: boolean;
}): Promise<ResolvedRequestAuth>;
export interface RequireServerSessionOptions {
    readonly trustProxy?: boolean;
    /** Optional relative path or trusted origin for redirect when unauthenticated. */
    readonly redirectTo?: string;
    /** Optional `redirect` function imported from `next/navigation`. */
    readonly redirect?: (url: string) => never;
}
/**
 * Enforces an authenticated DAL-verified session inside Next.js Server Components or Server Actions.
 */
export declare function requireServerSession(auth: AnySeaAuthEngine, headersSource: NextHeadersSource, options?: RequireServerSessionOptions): Promise<{
    readonly session: PublicSession;
    readonly user: PublicUser;
    readonly setCookie?: string;
}>;
/**
 * Edge-safe optimistic cookie presence check for Next.js `middleware.ts` / `proxy.ts` UX redirects.
 *
 * SECURITY NOTE: This function only inspects whether the session cookie is present.
 * Always verify real session validity in your Data Access Layer via `getServerSession()` or `requireServerSession()`.
 */
export declare function hasSessionCookie(requestOrHeaders: Request | HeadersInput, cookieName?: string): boolean;
//# sourceMappingURL=index.d.ts.map