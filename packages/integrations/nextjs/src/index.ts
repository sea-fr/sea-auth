import {
  createAuthHandler,
  resolveRequestAuth,
  type AnySeaAuthEngine,
  type AuthHandlerOptions,
  type ResolvedRequestAuth,
} from '@sea-auth/http';
import {
  parseCookies,
  readHeader,
  validateRedirectUrl,
  type HeadersInput,
  type PublicSession,
  type PublicUser,
} from 'sea-auth';

export type NextRouteMethodHandler = (request: Request, context?: unknown) => Promise<Response>;

export interface NextRouteHandlers {
  readonly GET: NextRouteMethodHandler;
  readonly POST: NextRouteMethodHandler;
  readonly PUT: NextRouteMethodHandler;
  readonly PATCH: NextRouteMethodHandler;
  readonly DELETE: NextRouteMethodHandler;
}

export type NextHeadersSource =
  | HeadersInput
  | Promise<HeadersInput>
  | (() => HeadersInput | Promise<HeadersInput>);

export class NextAuthUnauthorizedError extends Error {
  readonly status = 401;
  readonly code = 'AUTH_UNAUTHORIZED';

  constructor(message = 'Authentication is required.') {
    super(message);
    this.name = 'NextAuthUnauthorizedError';
  }
}

export class NextAuthRedirectError extends Error {
  readonly status = 302;
  readonly location: string;

  constructor(location: string) {
    super(`Redirecting to ${location}`);
    this.name = 'NextAuthRedirectError';
    this.location = location;
  }
}

/**
 * Creates Next.js App Router route handlers (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`)
 * for `app/api/auth/[...all]/route.ts`.
 */
export function createNextRouteHandler(
  auth: AnySeaAuthEngine,
  options: AuthHandlerOptions = {}
): NextRouteHandlers {
  const handler = createAuthHandler(auth, options);
  const methodHandler: NextRouteMethodHandler = async (request) => handler(request);

  return {
    GET: methodHandler,
    POST: methodHandler,
    PUT: methodHandler,
    PATCH: methodHandler,
    DELETE: methodHandler,
  };
}

/**
 * Verifies the active Sea Auth session directly against the Data Access Layer (DAL)
 * inside Next.js Server Components, Route Handlers, or Server Actions.
 *
 * Accepts `headers()` from `next/headers` (compatible with both Next.js 14 sync and Next.js 15+ async `headers()`).
 * Always performs real server-side session lookup rather than trusting middleware headers alone.
 */
export async function getServerSession(
  auth: AnySeaAuthEngine,
  headersSource: NextHeadersSource,
  options?: { readonly trustProxy?: boolean }
): Promise<ResolvedRequestAuth> {
  const resolvedHeaders =
    typeof headersSource === 'function' ? await headersSource() : await headersSource;

  return resolveRequestAuth(auth, resolvedHeaders, {
    ...(options?.trustProxy !== undefined ? { trustProxy: options.trustProxy } : {}),
  });
}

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
export async function requireServerSession(
  auth: AnySeaAuthEngine,
  headersSource: NextHeadersSource,
  options: RequireServerSessionOptions = {}
): Promise<{ readonly session: PublicSession; readonly user: PublicUser; readonly setCookie?: string }> {
  const resolved = await getServerSession(auth, headersSource, {
    ...(options.trustProxy !== undefined ? { trustProxy: options.trustProxy } : {}),
  });

  if (resolved.session && resolved.user) {
    return {
      session: resolved.session,
      user: resolved.user,
      ...(resolved.setCookie !== undefined ? { setCookie: resolved.setCookie } : {}),
    };
  }

  if (options.redirectTo !== undefined) {
    const safeLocation = validateRedirectUrl(options.redirectTo, auth.config.trustedOrigins);
    if (options.redirect) {
      options.redirect(safeLocation);
    }
    throw new NextAuthRedirectError(safeLocation);
  }

  throw new NextAuthUnauthorizedError();
}

/**
 * Edge-safe optimistic cookie presence check for Next.js `middleware.ts` / `proxy.ts` UX redirects.
 *
 * SECURITY NOTE: This function only inspects whether the session cookie is present.
 * Always verify real session validity in your Data Access Layer via `getServerSession()` or `requireServerSession()`.
 */
export function hasSessionCookie(
  requestOrHeaders: Request | HeadersInput,
  cookieName = 'sea_auth_session'
): boolean {
  const headers: HeadersInput =
    requestOrHeaders instanceof Request ? requestOrHeaders.headers : requestOrHeaders;
  const rawCookie = readHeader(headers, 'cookie');
  if (!rawCookie) return false;
  const parsed = parseCookies(rawCookie);
  const direct = parsed[cookieName];
  if (typeof direct === 'string' && direct.trim().length > 0) {
    return true;
  }
  if (!cookieName.startsWith('__Host-')) {
    const hostPrefixed = parsed[`__Host-${cookieName}`];
    return typeof hostPrefixed === 'string' && hostPrefixed.trim().length > 0;
  }
  return false;
}
