import { appendSetCookieToResponse, createAuthHandler, isAuthBasePath, resolveRequestAuth, } from '@sea-auth/http';
import { validateRedirectUrl, } from 'sea-auth';
/**
 * Default Seakit-compatible `HttpError` shape recognized by `createSeaHandler()`.
 */
export class SeakitAuthHttpError extends Error {
    status;
    body;
    constructor(status, message, code) {
        super(message);
        this.name = 'HttpError';
        this.status = status;
        this.body = code !== undefined ? { message, code } : { message };
    }
}
/**
 * Default Seakit-compatible `Redirect` shape recognized by `createSeaHandler()`.
 */
export class SeakitAuthRedirect {
    status;
    location;
    constructor(status, location) {
        this.status = status;
        this.location = location;
    }
}
function getSafeClientAddress(event) {
    try {
        return event.getClientAddress();
    }
    catch {
        return undefined;
    }
}
/**
 * Creates a native Seakit `Handle` composable with `sequence()` in `hooks.server.ts`.
 * Resolves the verified session onto `event.locals.session`, `event.locals.user`, and `event.locals.auth`,
 * handles sliding session cookie refresh, and optionally serves `auth.config.basePath` endpoints.
 */
export function createSeaAuthHandle(auth, options = {}) {
    const handleAuthRoutes = options.handleAuthRoutes !== false;
    const authHandler = createAuthHandler(auth, options);
    return async function seaAuthSeakitHandle({ event, resolve }) {
        const clientIp = getSafeClientAddress(event);
        if (handleAuthRoutes && isAuthBasePath(event.url.pathname, auth.config.basePath)) {
            return authHandler(event.request, {
                ...(clientIp !== undefined ? { ipAddress: clientIp } : {}),
            });
        }
        // Prefer native Seakit event.cookies if cookie header is absent (e.g., SSR subrequests)
        const headers = new Headers(event.request.headers);
        if (!headers.has('cookie')) {
            const cookieVal = event.cookies.get(auth.config.cookie.name);
            if (cookieVal) {
                headers.set('cookie', `${auth.config.cookie.name}=${encodeURIComponent(cookieVal)}`);
            }
        }
        const resolved = await resolveRequestAuth(auth, headers, {
            ...(clientIp !== undefined ? { ipAddress: clientIp } : {}),
            ...(options.trustProxy !== undefined ? { trustProxy: options.trustProxy } : {}),
        });
        event.locals.session = resolved.session;
        event.locals.user = resolved.user;
        event.locals.auth = {
            auth,
            session: resolved.session,
            user: resolved.user,
        };
        const response = await resolve(event);
        if (resolved.setCookie) {
            return appendSetCookieToResponse(response, resolved.setCookie);
        }
        return response;
    };
}
/**
 * Creates a native Seakit `ServerRouteModule` (`{ GET, POST, PUT, PATCH, DELETE, OPTIONS }`)
 * for mounting on `/api/auth/[...all]/+server.ts`.
 */
export function createSeaAuthEndpoint(auth, options = {}) {
    const authHandler = createAuthHandler(auth, options);
    const dispatch = (event) => {
        const clientIp = getSafeClientAddress(event);
        return authHandler(event.request, {
            ...(clientIp !== undefined ? { ipAddress: clientIp } : {}),
        });
    };
    return {
        GET: dispatch,
        POST: dispatch,
        PUT: dispatch,
        PATCH: dispatch,
        DELETE: dispatch,
        OPTIONS: dispatch,
    };
}
/**
 * Enforces an authenticated session inside Seakit `load`, `actions`, or `+server.ts` endpoints.
 * Throws a Seakit `Redirect` when `redirectTo` is specified (validated against open-redirect),
 * or a Seakit `HttpError(401)` otherwise.
 */
export function requireSession(event, options = {}) {
    const session = event.locals.session ?? event.locals.auth?.session ?? null;
    const user = event.locals.user ?? event.locals.auth?.user ?? null;
    if (session && user) {
        return { session, user };
    }
    if (options.redirectTo !== undefined) {
        const trustedOrigins = event.locals.auth?.auth.config.trustedOrigins ?? [];
        const safeLocation = validateRedirectUrl(options.redirectTo, trustedOrigins);
        if (options.redirect) {
            options.redirect(302, safeLocation);
        }
        throw new SeakitAuthRedirect(302, safeLocation);
    }
    if (options.error) {
        options.error(401, { message: 'Authentication is required.', code: 'AUTH_UNAUTHORIZED' });
    }
    throw new SeakitAuthHttpError(401, 'Authentication is required.', 'AUTH_UNAUTHORIZED');
}
function defaultPermissionCheck(user, permission) {
    const meta = user.metadata;
    if (!meta)
        return false;
    const perms = meta['permissions'];
    if (Array.isArray(perms) && perms.includes(permission)) {
        return true;
    }
    const roles = meta['roles'];
    if (Array.isArray(roles) && roles.includes('admin')) {
        return true;
    }
    return false;
}
/**
 * Enforces an authenticated session plus a granular permission check inside Seakit loaders,
 * form actions (`asActionFailure: true`), or API endpoints (`403 Forbidden`).
 */
export async function requirePermission(event, permission, options = {}) {
    const { session, user } = requireSession(event, {
        ...(options.error !== undefined ? { error: options.error } : {}),
    });
    const allowed = options.check
        ? await options.check(user, session, permission)
        : defaultPermissionCheck(user, permission);
    if (allowed) {
        return { session, user };
    }
    const failureBody = {
        code: 'AUTHZ_FORBIDDEN',
        message: `Missing required permission: "${permission}".`,
    };
    if (options.asActionFailure) {
        if (options.fail) {
            return options.fail(403, failureBody);
        }
        return { status: 403, data: failureBody };
    }
    if (options.error) {
        options.error(403, failureBody);
    }
    throw new SeakitAuthHttpError(403, failureBody.message, failureBody.code);
}
//# sourceMappingURL=index.js.map