import type { ServerResponse } from 'node:http';
import {
  createNodeAuthHandler,
  resolveRequestAuth,
  type AnySeaAuthEngine,
  type AuthHandlerOptions,
  type NodeIncomingRequestLike,
  type SeaAuthLocalsContext,
} from '@sea-auth/http';
import { validateRedirectUrl } from 'sea-auth';

export interface ExpressRequestLike extends NodeIncomingRequestLike {
  seaAuth?: SeaAuthLocalsContext | undefined;
}

export interface ExpressResponseLike extends ServerResponse {
  status?: ((code: number) => unknown) | undefined;
  json?: ((body?: unknown) => unknown) | undefined;
  redirect?: ((status: number, url: string) => unknown) | undefined;
  append?: ((field: string, value?: string | string[]) => unknown) | undefined;
}

export type ExpressNextFunction = (err?: unknown) => void;
export type ExpressHandler = (
  req: ExpressRequestLike,
  res: ExpressResponseLike,
  next: ExpressNextFunction
) => void | Promise<void>;

/**
 * Express middleware resolving the verified Sea Auth session onto `req.seaAuth`
 * and forwarding sliding-session `Set-Cookie` refresh headers cleanly.
 */
export function createExpressAuthMiddleware(
  auth: AnySeaAuthEngine,
  options?: { readonly trustProxy?: boolean }
): ExpressHandler {
  return async function seaAuthExpressMiddleware(req, res, next) {
    try {
      const fallbackIp = req.ip ?? req.socket?.remoteAddress;
      const resolved = await resolveRequestAuth(auth, req.headers, {
        ...(fallbackIp !== undefined ? { ipAddress: fallbackIp } : {}),
        ...(options?.trustProxy !== undefined ? { trustProxy: options.trustProxy } : {}),
      });

      req.seaAuth = {
        auth,
        session: resolved.session,
        user: resolved.user,
      };

      if (resolved.setCookie) {
        if (typeof res.append === 'function') {
          res.append('Set-Cookie', resolved.setCookie);
        } else {
          const existing = res.getHeader('set-cookie');
          if (!existing) {
            res.setHeader('set-cookie', resolved.setCookie);
          } else if (Array.isArray(existing)) {
            res.setHeader('set-cookie', [...existing.map(String), resolved.setCookie]);
          } else {
            res.setHeader('set-cookie', [String(existing), resolved.setCookie]);
          }
        }
      }

      next();
    } catch (err) {
      next(err);
    }
  };
}

/**
 * Express route handler mounting all Sea Auth REST & plugin endpoints under `auth.config.basePath`.
 * Works seamlessly whether `express.json()` is mounted before or after.
 */
export function createExpressAuthHandler(
  auth: AnySeaAuthEngine,
  options: AuthHandlerOptions = {}
): ExpressHandler {
  const nodeHandler = createNodeAuthHandler(auth, options);

  return async function seaAuthExpressRouteHandler(req, res, next) {
    try {
      await nodeHandler(req, res);
    } catch (err) {
      next(err);
    }
  };
}

export interface RequireExpressAuthOptions {
  /** Optional relative path or trusted origin for browser redirect instead of 401 JSON. */
  readonly redirectTo?: string;
}

/**
 * Express route guard requiring an authenticated `req.seaAuth.session` populated by `createExpressAuthMiddleware`.
 */
export function requireExpressAuth(options: RequireExpressAuthOptions = {}): ExpressHandler {
  return function seaAuthRequireExpress(req, res, next) {
    if (req.seaAuth?.session && req.seaAuth.user) {
      next();
      return;
    }

    if (options.redirectTo !== undefined) {
      const trustedOrigins = req.seaAuth?.auth.config.trustedOrigins ?? [];
      const safeLocation = validateRedirectUrl(options.redirectTo, trustedOrigins);
      if (typeof res.redirect === 'function') {
        res.redirect(302, safeLocation);
      } else {
        res.statusCode = 302;
        res.setHeader('location', safeLocation);
        res.end();
      }
      return;
    }

    const payload = {
      error: {
        code: 'AUTH_UNAUTHORIZED',
        message: 'Authentication is required.',
      },
    };
    res.setHeader('cache-control', 'no-store');
    if (typeof res.status === 'function' && typeof res.json === 'function') {
      res.status(401);
      res.json(payload);
    } else {
      res.statusCode = 401;
      res.setHeader('content-type', 'application/json; charset=utf-8');
      res.end(JSON.stringify(payload));
    }
  };
}
