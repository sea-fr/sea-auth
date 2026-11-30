import {
  createAuthHandler,
  resolveRequestAuth,
  type AnySeaAuthEngine,
  type AuthHandlerOptions,
  type SeaAuthLocalsContext,
} from '@sea-auth/http';
import { validateRedirectUrl, type HeadersInput } from 'sea-auth';

export interface FastifyRequestLike {
  readonly method?: string;
  readonly url?: string;
  readonly headers: HeadersInput;
  readonly ip?: string;
  readonly protocol?: string;
  readonly hostname?: string;
  readonly body?: unknown;
  seaAuth?: SeaAuthLocalsContext | null;
}

export interface FastifyReplyLike {
  code(statusCode: number): FastifyReplyLike;
  header(name: string, value: string | string[]): FastifyReplyLike;
  getHeader?(name: string): string | string[] | number | undefined;
  redirect(url: string, code?: number): unknown;
  send(payload?: unknown): unknown;
}

export type FastifyHookHandler = (
  request: FastifyRequestLike,
  reply: FastifyReplyLike
) => Promise<void> | void;

export type FastifyRouteHandler = (
  request: FastifyRequestLike,
  reply: FastifyReplyLike
) => Promise<unknown>;

export interface FastifyInstanceLike {
  decorateRequest(property: string, value: unknown): void;
  addHook(name: 'onRequest' | 'preHandler', hook: FastifyHookHandler): void;
  route(options: {
    method: readonly string[] | string[];
    url: string;
    handler: FastifyRouteHandler;
  }): void;
}

export interface FastifyAuthPluginOptions extends AuthHandlerOptions {
  /**
   * Automatically mount all Sea Auth REST & plugin routes under `auth.config.basePath`.
   * Default: `true`.
   */
  readonly mountRoutes?: boolean;
}

function appendReplySetCookie(reply: FastifyReplyLike, setCookie: string): void {
  const existing = typeof reply.getHeader === 'function' ? reply.getHeader('set-cookie') : undefined;
  if (!existing) {
    reply.header('set-cookie', setCookie);
  } else if (Array.isArray(existing)) {
    reply.header('set-cookie', [...existing.map(String), setCookie]);
  } else {
    reply.header('set-cookie', [String(existing), setCookie]);
  }
}

function toWebHeaders(input: HeadersInput): Headers {
  const headers = new Headers();
  if (input instanceof Headers) {
    input.forEach((value, key) => headers.append(key, value));
    return headers;
  }
  for (const [key, value] of Object.entries(input)) {
    if (value === undefined) continue;
    if (Array.isArray(value)) {
      for (const item of value) {
        headers.append(key, item);
      }
    } else {
      headers.set(key, value);
    }
  }
  return headers;
}

function buildWebRequestFromFastify(request: FastifyRequestLike, trustProxy: boolean): Request {
  const headers = toWebHeaders(request.headers);
  const proto =
    (trustProxy ? headers.get('x-forwarded-proto')?.split(',')[0]?.trim() : undefined) ??
    request.protocol ??
    'http';
  const host =
    (trustProxy ? headers.get('x-forwarded-host')?.split(',')[0]?.trim() : undefined) ??
    headers.get('host') ??
    request.hostname ??
    'localhost';
  const rawUrl = request.url ?? '/';
  const fullUrl = rawUrl.startsWith('http://') || rawUrl.startsWith('https://')
    ? rawUrl
    : `${proto}://${host}${rawUrl.startsWith('/') ? rawUrl : `/${rawUrl}`}`;

  const method = (request.method ?? 'GET').toUpperCase();
  if (method === 'GET' || method === 'HEAD') {
    return new Request(fullUrl, { method, headers });
  }

  let body: string | undefined;
  if (request.body !== undefined && request.body !== null) {
    body = typeof request.body === 'string' ? request.body : JSON.stringify(request.body);
    if (!headers.has('content-type')) {
      headers.set('content-type', 'application/json; charset=utf-8');
    }
  }

  return new Request(fullUrl, {
    method,
    headers,
    ...(body !== undefined ? { body } : {}),
  });
}

async function sendWebResponseToFastify(response: Response, reply: FastifyReplyLike): Promise<unknown> {
  reply.code(response.status);

  const setCookies =
    typeof response.headers.getSetCookie === 'function'
      ? response.headers.getSetCookie()
      : (() => {
          const single = response.headers.get('set-cookie');
          return single ? [single] : [];
        })();

  response.headers.forEach((value, key) => {
    if (key.toLowerCase() === 'set-cookie') return;
    reply.header(key, value);
  });

  for (const cookie of setCookies) {
    appendReplySetCookie(reply, cookie);
  }

  const text = await response.text();
  return reply.send(text.length > 0 ? text : undefined);
}

/**
 * Creates a Fastify plugin that decorates `request.seaAuth`, populates verified sessions
 * in `onRequest`, forwards sliding-session `Set-Cookie` headers, and mounts `/api/auth/*`.
 * Works seamlessly for both live HTTP traffic and `fastify.inject()`.
 */
export function createFastifyAuthPlugin(
  auth: AnySeaAuthEngine,
  options: FastifyAuthPluginOptions = {}
): (fastify: FastifyInstanceLike) => Promise<void> {
  const authHandler = createAuthHandler(auth, options);
  const trustProxy = options.trustProxy === true;

  const plugin = async function seaAuthFastifyPlugin(fastify: FastifyInstanceLike): Promise<void> {
    if (auth.state === 'created') {
      await auth.init();
    }

    fastify.decorateRequest('seaAuth', null);

    fastify.addHook('onRequest', async (request, reply) => {
      const resolved = await resolveRequestAuth(auth, request.headers, {
        ...(request.ip !== undefined ? { ipAddress: request.ip } : {}),
        trustProxy,
      });

      request.seaAuth = {
        auth,
        session: resolved.session,
        user: resolved.user,
      };

      if (resolved.setCookie) {
        appendReplySetCookie(reply, resolved.setCookie);
      }
    });

    if (options.mountRoutes !== false) {
      const basePath = auth.config.basePath.endsWith('/') && auth.config.basePath.length > 1
        ? auth.config.basePath.slice(0, -1)
        : auth.config.basePath;

      const routeHandler: FastifyRouteHandler = async (request, reply) => {
        const webReq = buildWebRequestFromFastify(request, trustProxy);
        const webRes = await authHandler(webReq, {
          ...(request.ip !== undefined ? { ipAddress: request.ip } : {}),
          ...(request.body !== undefined ? { parsedBody: request.body } : {}),
        });
        return sendWebResponseToFastify(webRes, reply);
      };

      const methods = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];
      fastify.route({ method: methods, url: basePath, handler: routeHandler });
      fastify.route({ method: methods, url: `${basePath}/*`, handler: routeHandler });
    }
  };

  // Mark non-encapsulated for Fastify plugin system (compatible with fastify-plugin symbol convention)
  Object.defineProperty(plugin, Symbol.for('skip-override'), { value: true });
  return plugin;
}

export interface RequireFastifyAuthOptions {
  /** Optional relative path or trusted origin for browser redirect instead of 401 JSON. */
  readonly redirectTo?: string;
}

/**
 * Fastify `preHandler` guard requiring an authenticated `request.seaAuth.session`.
 */
export function requireFastifyAuth(options: RequireFastifyAuthOptions = {}): FastifyHookHandler {
  return async function seaAuthRequireFastify(request, reply) {
    if (request.seaAuth?.session && request.seaAuth.user) {
      return;
    }

    if (options.redirectTo !== undefined) {
      const trustedOrigins = request.seaAuth?.auth.config.trustedOrigins ?? [];
      const safeLocation = validateRedirectUrl(options.redirectTo, trustedOrigins);
      reply.redirect(safeLocation, 302);
      return;
    }

    reply
      .code(401)
      .header('cache-control', 'no-store')
      .header('content-type', 'application/json; charset=utf-8')
      .send({
        error: {
          code: 'AUTH_UNAUTHORIZED',
          message: 'Authentication is required.',
        },
      });
  };
}
