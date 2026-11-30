import type { AnySeaAuthPlugin, HeadersInput, PublicSession, PublicUser, SeaAuthEngine } from 'sea-auth';
export type AnySeaAuthEngine = SeaAuthEngine<readonly AnySeaAuthPlugin[]>;
export interface AuthHandlerOptions {
    /**
     * Trust `X-Forwarded-For` / `X-Real-IP` headers for client IP extraction.
     * Default: `false` (prevents IP spoofing against brute-force rate limiters when not behind a trusted proxy).
     */
    readonly trustProxy?: boolean;
    /**
     * Enforce Origin / Sec-Fetch-Site CSRF protection on mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`).
     * Default: `true`.
     */
    readonly checkOrigin?: boolean;
    /**
     * Maximum JSON request body size in bytes. Default: `65536` (64 KiB).
     */
    readonly maxBodyBytes?: number;
    /**
     * When `true`, include raw bearer `token` in JSON sign-up/sign-in/refresh responses in addition to `Set-Cookie`.
     * Default: `false` (cookie-first defense against XSS token theft).
     */
    readonly exposeTokensInBody?: boolean;
    /**
     * Optional custom error hook for server-side observability (never alters sanitized HTTP error payloads).
     */
    readonly onError?: (err: unknown, request: Request) => void | Promise<void>;
}
export interface RequestAuthContext {
    readonly ipAddress?: string;
    /** Optional pre-parsed JSON body (e.g. when Express `express.json()` already consumed the stream). */
    readonly parsedBody?: unknown;
}
export interface ResolvedRequestAuth {
    readonly session: PublicSession | null;
    readonly user: PublicUser | null;
    readonly refreshed: boolean;
    readonly setCookie?: string;
}
export interface SeaAuthLocalsContext {
    readonly auth: AnySeaAuthEngine;
    readonly session: PublicSession | null;
    readonly user: PublicUser | null;
}
/**
 * Safely extracts a client IP address. Only trusts proxy forwarding headers when `trustProxy` is true.
 */
export declare function extractClientIp(headers: HeadersInput | undefined, fallbackIp?: string, trustProxy?: boolean): string | undefined;
/**
 * Applies OWASP-recommended security headers for authentication endpoints (no caching, no MIME sniffing).
 */
export declare function applyAuthSecurityHeaders(headers: Headers): void;
/**
 * Checks whether a pathname belongs to Sea Auth's configured `basePath` (exact match or sub-route).
 */
export declare function isAuthBasePath(pathname: string, basePath: string): boolean;
/**
 * Appends a `Set-Cookie` header onto a Web Standard `Response` safely (handling immutable responses).
 */
export declare function appendSetCookieToResponse(response: Response, setCookie: string): Response;
/**
 * Resolves the verified session & public user from any Web Standard `Headers` / Node headers map.
 */
export declare function resolveRequestAuth(auth: AnySeaAuthEngine, headers: HeadersInput, options?: {
    readonly ipAddress?: string;
    readonly trustProxy?: boolean;
}): Promise<ResolvedRequestAuth>;
//# sourceMappingURL=context.d.ts.map