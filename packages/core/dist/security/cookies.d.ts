import type { ResolvedSeaAuthConfig } from '../config/config';
import type { DeepReadonly } from '../types/common';
/**
 * Parses an HTTP `Cookie` header into a prototype-free map to prevent prototype pollution.
 */
export declare function parseCookies(cookieHeader: string | null | undefined): Readonly<Record<string, string>>;
/**
 * Serializes a secure `Set-Cookie` header value using resolved Sea Auth cookie settings.
 */
export declare function serializeSessionCookie(token: string, cookieConfig: DeepReadonly<ResolvedSeaAuthConfig['cookie']>, maxAgeSeconds: number): string;
/**
 * Serializes a `Set-Cookie` header that immediately expires and clears the session cookie.
 */
export declare function serializeClearCookie(cookieConfig: DeepReadonly<ResolvedSeaAuthConfig['cookie']>): string;
export type HeadersInput = Headers | Readonly<Record<string, string | string[] | undefined>>;
export declare function readHeader(headers: HeadersInput | undefined, name: string): string | undefined;
/**
 * Extracts a raw session token from request headers (cookie-first, optional Bearer fallback).
 */
export declare function extractSessionToken(headers: HeadersInput | undefined, cookieName: string, allowBearerToken?: boolean): string | undefined;
//# sourceMappingURL=cookies.d.ts.map