import type { ServerResponse } from 'node:http';
import {
  createAuthHandler,
  createNodeAuthHandler,
  resolveRequestAuth,
  type AnySeaAuthEngine,
  type AuthHandlerOptions,
  type NodeIncomingRequestLike,
  type SeaAuthLocalsContext,
} from '@sea-auth/http';
import { validateRedirectUrl, type PublicSession, type PublicUser } from 'sea-auth';

export interface NuxtEventContext extends Record<string, unknown> {
  seaAuth?: SeaAuthLocalsContext;
  session?: PublicSession | null;
  user?: PublicUser | null;
}

export interface H3EventLike {
  readonly context: NuxtEventContext;
  readonly node?: {
    readonly req: NodeIncomingRequestLike;
    readonly res: ServerResponse;
  };
  readonly web?: {
    readonly request: Request;
  };
}

export class NuxtAuthHttpError extends Error {
  readonly statusCode: number;
  readonly statusMessage: string;
  readonly data: { readonly code: string; readonly message: string };

  constructor(statusCode: number, code: string, message: string) {
    super(message);
    this.name = 'NuxtAuthHttpError';
    this.statusCode = statusCode;
    this.statusMessage = message;
    this.data = { code, message };
  }
}

export class NuxtAuthRedirectError extends Error {
  readonly statusCode = 302;
  readonly location: string;

  constructor(location: string) {
    super(`Redirecting to ${location}`);
    this.name = 'NuxtAuthRedirectError';
    this.location = location;
  }
}

function appendNodeSetCookie(res: ServerResponse, setCookie: string): void {
  const existing = res.getHeader('set-cookie');
  if (!existing) {
    res.setHeader('set-cookie', setCookie);
  } else if (Array.isArray(existing)) {
    res.setHeader('set-cookie', [...existing.map(String), setCookie]);
  } else {
    res.setHeader('set-cookie', [String(existing), setCookie]);
  }
}

/**
 * Creates a Nitro/h3 event handler for Nuxt (`server/api/auth/[...].ts`).
 * Supports both Web Standard `event.web.request` (Cloudflare/Edge/Deno) and Node `event.node.req`/`res`.
 */
export function createNuxtAuthHandler(
  auth: AnySeaAuthEngine,
  options: AuthHandlerOptions = {}
): (event: H3EventLike) => Promise<Response | undefined> {
  const webHandler = createAuthHandler(auth, options);
  const nodeHandler = createNodeAuthHandler(auth, options);

  return async function seaAuthNuxtHandler(event: H3EventLike): Promise<Response | undefined> {
    if (event.web?.request) {
      return webHandler(event.web.request);
    }

    if (event.node?.req && event.node?.res) {
      await nodeHandler(event.node.req, event.node.res);
      return undefined;
    }

    throw new NuxtAuthHttpError(
      500,
      'AUTH_INTERNAL_ERROR',
      'Unsupported h3 event shape: expected event.web.request or event.node.req/res.'
    );
  };
}

/**
 * Creates a Nuxt server middleware (`server/middleware/auth.ts`) that resolves verified
 * Sea Auth session state onto `event.context.seaAuth`, `event.context.session`, and `event.context.user`.
 */
export function createNuxtAuthMiddleware(
  auth: AnySeaAuthEngine,
  options?: { readonly trustProxy?: boolean }
): (event: H3EventLike) => Promise<void> {
  return async function seaAuthNuxtMiddleware(event: H3EventLike): Promise<void> {
    const headers = event.web?.request.headers ?? event.node?.req.headers;
    if (!headers) {
      event.context.seaAuth = { auth, session: null, user: null };
      event.context.session = null;
      event.context.user = null;
      return;
    }

    const fallbackIp = event.node?.req.ip ?? event.node?.req.socket?.remoteAddress;
    const resolved = await resolveRequestAuth(auth, headers, {
      ...(fallbackIp !== undefined ? { ipAddress: fallbackIp } : {}),
      ...(options?.trustProxy !== undefined ? { trustProxy: options.trustProxy } : {}),
    });

    event.context.seaAuth = {
      auth,
      session: resolved.session,
      user: resolved.user,
    };
    event.context.session = resolved.session;
    event.context.user = resolved.user;

    if (resolved.setCookie && event.node?.res) {
      appendNodeSetCookie(event.node.res, resolved.setCookie);
    }
  };
}

/**
 * Reads the resolved Sea Auth session from a Nuxt/h3 event context.
 */
export function getNuxtSession(event: H3EventLike): {
  readonly session: PublicSession | null;
  readonly user: PublicUser | null;
} {
  return {
    session: event.context.seaAuth?.session ?? event.context.session ?? null,
    user: event.context.seaAuth?.user ?? event.context.user ?? null,
  };
}

export interface RequireNuxtSessionOptions {
  /** Optional relative path or trusted origin for browser redirect when unauthenticated. */
  readonly redirectTo?: string;
}

/**
 * Enforces an authenticated Sea Auth session in a Nuxt server route (`server/api/*`).
 */
export function requireNuxtSession(
  event: H3EventLike,
  options: RequireNuxtSessionOptions = {}
): { readonly session: PublicSession; readonly user: PublicUser } {
  const { session, user } = getNuxtSession(event);
  if (session && user) {
    return { session, user };
  }

  if (options.redirectTo !== undefined) {
    const trustedOrigins = event.context.seaAuth?.auth.config.trustedOrigins ?? [];
    const safeLocation = validateRedirectUrl(options.redirectTo, trustedOrigins);
    if (event.node?.res) {
      event.node.res.statusCode = 302;
      event.node.res.setHeader('location', safeLocation);
      event.node.res.setHeader('cache-control', 'no-store');
      event.node.res.end();
    }
    throw new NuxtAuthRedirectError(safeLocation);
  }

  throw new NuxtAuthHttpError(401, 'AUTH_UNAUTHORIZED', 'Authentication is required.');
}
