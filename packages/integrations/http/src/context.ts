import type {
  AnySeaAuthPlugin,
  HeadersInput,
  PublicSession,
  PublicUser,
  SeaAuthEngine,
} from 'sea-auth';
import { readHeader } from 'sea-auth';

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
export function extractClientIp(
  headers: HeadersInput | undefined,
  fallbackIp?: string,
  trustProxy = false
): string | undefined {
  if (trustProxy && headers) {
    const xff = readHeader(headers, 'x-forwarded-for');
    if (xff) {
      const first = xff.split(',')[0]?.trim();
      if (first && first.length <= 64) return first;
    }
    const realIp = readHeader(headers, 'x-real-ip')?.trim();
    if (realIp && realIp.length <= 64) return realIp;
  }

  if (fallbackIp && fallbackIp.trim().length > 0) {
    return fallbackIp.trim();
  }
  return undefined;
}

/**
 * Applies OWASP-recommended security headers for authentication endpoints (no caching, no MIME sniffing).
 */
export function applyAuthSecurityHeaders(headers: Headers): void {
  if (!headers.has('cache-control')) {
    headers.set('cache-control', 'no-store, no-cache, must-revalidate');
  }
  if (!headers.has('pragma')) {
    headers.set('pragma', 'no-cache');
  }
  if (!headers.has('x-content-type-options')) {
    headers.set('x-content-type-options', 'nosniff');
  }
  const existingVary = headers.get('vary');
  if (!existingVary) {
    headers.set('vary', 'Cookie, Origin');
  } else if (!existingVary.toLowerCase().includes('cookie')) {
    headers.set('vary', `${existingVary}, Cookie`);
  }
}

/**
 * Checks whether a pathname belongs to Sea Auth's configured `basePath` (exact match or sub-route).
 */
export function isAuthBasePath(pathname: string, basePath: string): boolean {
  const normalizedBase = basePath.endsWith('/') && basePath.length > 1 ? basePath.slice(0, -1) : basePath;
  return pathname === normalizedBase || pathname.startsWith(`${normalizedBase}/`);
}

/**
 * Appends a `Set-Cookie` header onto a Web Standard `Response` safely (handling immutable responses).
 */
export function appendSetCookieToResponse(response: Response, setCookie: string): Response {
  try {
    response.headers.append('set-cookie', setCookie);
    return response;
  } catch {
    const clonedHeaders = new Headers(response.headers);
    clonedHeaders.append('set-cookie', setCookie);
    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers: clonedHeaders,
    });
  }
}

/**
 * Resolves the verified session & public user from any Web Standard `Headers` / Node headers map.
 */
export async function resolveRequestAuth(
  auth: AnySeaAuthEngine,
  headers: HeadersInput,
  options?: { readonly ipAddress?: string; readonly trustProxy?: boolean }
): Promise<ResolvedRequestAuth> {
  if (auth.state === 'created') {
    await auth.init();
  }

  const ipAddress = extractClientIp(headers, options?.ipAddress, options?.trustProxy === true);
  const userAgent = readHeader(headers, 'user-agent');
  const validated = await auth.getSession({
    headers,
    ...(ipAddress !== undefined ? { ipAddress } : {}),
    ...(userAgent !== undefined ? { userAgent } : {}),
  });

  if (!validated) {
    return {
      session: null,
      user: null,
      refreshed: false,
    };
  }

  return {
    session: validated.session,
    user: validated.user,
    refreshed: validated.refreshed,
    ...(validated.setCookie !== undefined ? { setCookie: validated.setCookie } : {}),
  };
}
