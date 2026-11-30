import { SeaAuthAuthenticationError, SeaAuthError, SeaAuthSecurityError, SeaAuthValidationError, isSeaAuthError, readHeader, validateRequestOrigin, } from 'sea-auth';
import { applyAuthSecurityHeaders, extractClientIp, isAuthBasePath, } from './context';
const DEFAULT_MAX_BODY_BYTES = 65_536; // 64 KiB
const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const ALLOWED_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);
const NOOP_LOGGER = Object.freeze({
    debug: () => undefined,
    info: () => undefined,
    warn: () => undefined,
    error: () => undefined,
});
function jsonResponse(body, status = 200, setCookies) {
    const headers = new Headers({
        'content-type': 'application/json; charset=utf-8',
    });
    applyAuthSecurityHeaders(headers);
    if (setCookies) {
        for (const cookie of setCookies) {
            if (cookie)
                headers.append('set-cookie', cookie);
        }
    }
    return new Response(JSON.stringify(body), { status, headers });
}
function errorResponse(err) {
    if (isSeaAuthError(err)) {
        return jsonResponse(err.toPublicJSON(), err.status);
    }
    return jsonResponse({
        error: {
            code: 'INTERNAL_ERROR',
            message: 'An unexpected authentication error occurred.',
        },
    }, 500);
}
async function parseJsonBody(request, maxBodyBytes, preParsed) {
    if (preParsed !== undefined) {
        if (preParsed === null)
            return {};
        if (typeof preParsed !== 'object' || Array.isArray(preParsed)) {
            throw new SeaAuthValidationError('VALIDATION_FAILED', 'Request body must be a JSON object.');
        }
        return preParsed;
    }
    const contentLength = readHeader(request.headers, 'content-length');
    if (contentLength) {
        const declaredBytes = Number(contentLength);
        if (Number.isFinite(declaredBytes) && declaredBytes > maxBodyBytes) {
            throw new SeaAuthValidationError('VALIDATION_FAILED', `Request payload exceeds maximum allowed size (${maxBodyBytes} bytes).`);
        }
    }
    const contentType = readHeader(request.headers, 'content-type') ?? '';
    const text = await request.text();
    if (text.trim().length === 0) {
        return {};
    }
    const byteLength = new TextEncoder().encode(text).byteLength;
    if (byteLength > maxBodyBytes) {
        throw new SeaAuthValidationError('VALIDATION_FAILED', `Request payload exceeds maximum allowed size (${maxBodyBytes} bytes).`);
    }
    if (contentType && !contentType.toLowerCase().includes('application/json')) {
        throw new SeaAuthValidationError('VALIDATION_FAILED', 'Content-Type must be application/json.');
    }
    let parsed;
    try {
        parsed = JSON.parse(text);
    }
    catch {
        throw new SeaAuthValidationError('VALIDATION_FAILED', 'Malformed JSON request body.');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new SeaAuthValidationError('VALIDATION_FAILED', 'Request body must be a JSON object.');
    }
    return parsed;
}
function readOptionalString(obj, key) {
    const value = obj[key];
    if (value === undefined)
        return undefined;
    if (typeof value !== 'string') {
        throw new SeaAuthValidationError('VALIDATION_FAILED', `Field "${key}" must be a string.`);
    }
    return value;
}
function readRequiredString(obj, key) {
    const value = obj[key];
    if (typeof value !== 'string' || value.trim().length === 0) {
        throw new SeaAuthValidationError('VALIDATION_FAILED', `Field "${key}" is required.`);
    }
    return value;
}
function readOptionalBoolean(obj, key) {
    const value = obj[key];
    if (value === undefined)
        return undefined;
    if (typeof value !== 'boolean') {
        throw new SeaAuthValidationError('VALIDATION_FAILED', `Field "${key}" must be a boolean.`);
    }
    return value;
}
function readOptionalRecord(obj, key) {
    const value = obj[key];
    if (value === undefined)
        return undefined;
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
        throw new SeaAuthValidationError('VALIDATION_FAILED', `Field "${key}" must be an object.`);
    }
    return value;
}
function normalizeRelativeRoute(pathname, basePath) {
    const cleanBase = basePath.endsWith('/') && basePath.length > 1 ? basePath.slice(0, -1) : basePath;
    const sub = pathname.slice(cleanBase.length) || '/';
    return sub.length > 1 && sub.endsWith('/') ? sub.slice(0, -1) : sub;
}
/**
 * Creates a Web Standard `(request: Request, ctx?) => Promise<Response>` handler for all
 * Sea Auth Core authentication routes and registered plugin routes.
 */
export function createAuthHandler(auth, options = {}) {
    const trustProxy = options.trustProxy === true;
    const checkOrigin = options.checkOrigin !== false;
    const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
    const exposeTokensInBody = options.exposeTokensInBody === true;
    return async function seaAuthFetchHandler(request, context) {
        try {
            if (auth.state === 'created') {
                await auth.init();
            }
            const method = request.method.toUpperCase();
            const url = new URL(request.url);
            const basePath = auth.config.basePath;
            if (!isAuthBasePath(url.pathname, basePath)) {
                return jsonResponse({ error: { code: 'NOT_FOUND', message: 'Authentication route not found.' } }, 404);
            }
            if (!ALLOWED_METHODS.has(method)) {
                return jsonResponse({ error: { code: 'METHOD_NOT_ALLOWED', message: 'HTTP method not allowed.' } }, 405);
            }
            // CORS preflight / OPTIONS handling restricted strictly to trusted origins
            if (method === 'OPTIONS') {
                const reqOrigin = readHeader(request.headers, 'origin');
                const headers = new Headers();
                applyAuthSecurityHeaders(headers);
                if (reqOrigin && auth.config.trustedOrigins.includes(reqOrigin)) {
                    headers.set('access-control-allow-origin', reqOrigin);
                    headers.set('access-control-allow-credentials', 'true');
                    headers.set('access-control-allow-methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
                    headers.set('access-control-allow-headers', 'Content-Type, Authorization, X-CSRF-Token');
                }
                return new Response(null, { status: 204, headers });
            }
            // Enforce Origin / Sec-Fetch-Site CSRF defense on every mutating auth route
            if (checkOrigin && MUTATING_METHODS.has(method)) {
                validateRequestOrigin(request.headers, auth.config.trustedOrigins);
            }
            const ipAddress = extractClientIp(request.headers, context?.ipAddress, trustProxy);
            const userAgent = readHeader(request.headers, 'user-agent');
            const relativePath = normalizeRelativeRoute(url.pathname, basePath);
            const requestId = readHeader(request.headers, 'x-request-id') ?? crypto.randomUUID();
            const requestCtx = {
                request,
                url,
                method,
                headers: request.headers,
                requestId,
                ...(ipAddress !== undefined ? { ipAddress } : {}),
                ...(userAgent !== undefined ? { userAgent } : {}),
            };
            // Run plugin onRequest hooks (isolated by PluginManager; allows short-circuit Response)
            const shortCircuit = await auth.plugins.runOnRequest(requestCtx);
            if (shortCircuit instanceof Response) {
                applyAuthSecurityHeaders(shortCircuit.headers);
                return shortCircuit;
            }
            // 1. Health & safe non-sensitive status
            if (method === 'GET' && relativePath === '/health') {
                return jsonResponse({
                    ok: auth.state === 'ready',
                    state: auth.state,
                    version: auth.version,
                });
            }
            // 2. Sign Up
            if (method === 'POST' && relativePath === '/sign-up') {
                const body = await parseJsonBody(request, maxBodyBytes, context?.parsedBody);
                const name = body['name'] === null ? null : readOptionalString(body, 'name');
                const metadata = readOptionalRecord(body, 'metadata');
                const redirectTo = readOptionalString(body, 'redirectTo');
                const result = await auth.signUp({
                    email: readRequiredString(body, 'email'),
                    password: readRequiredString(body, 'password'),
                    ...(name !== undefined ? { name } : {}),
                    ...(metadata !== undefined ? { metadata } : {}),
                    ...(redirectTo !== undefined ? { redirectTo } : {}),
                    headers: request.headers,
                    ...(ipAddress !== undefined ? { ipAddress } : {}),
                    ...(userAgent !== undefined ? { userAgent } : {}),
                });
                return jsonResponse({
                    user: result.user,
                    session: result.session,
                    requiresEmailVerification: result.requiresEmailVerification,
                    ...(exposeTokensInBody && result.token !== undefined ? { token: result.token } : {}),
                }, 201, result.setCookie ? [result.setCookie] : undefined);
            }
            // 3. Sign In
            if (method === 'POST' && relativePath === '/sign-in') {
                const body = await parseJsonBody(request, maxBodyBytes, context?.parsedBody);
                const result = await auth.signIn({
                    email: readRequiredString(body, 'email'),
                    password: readRequiredString(body, 'password'),
                    headers: request.headers,
                    ...(ipAddress !== undefined ? { ipAddress } : {}),
                    ...(userAgent !== undefined ? { userAgent } : {}),
                });
                return jsonResponse({
                    user: result.user,
                    session: result.session,
                    ...(exposeTokensInBody ? { token: result.token } : {}),
                }, 200, [result.setCookie]);
            }
            // 4. Sign Out
            if (method === 'POST' && relativePath === '/sign-out') {
                const result = await auth.signOut({ headers: request.headers });
                return jsonResponse({ revoked: result.revoked }, 200, [result.clearCookie]);
            }
            // 5. Get Current Session & User
            if (method === 'GET' && relativePath === '/session') {
                const result = await auth.getSession({
                    headers: request.headers,
                    ...(ipAddress !== undefined ? { ipAddress } : {}),
                    ...(userAgent !== undefined ? { userAgent } : {}),
                });
                if (!result) {
                    return jsonResponse({ session: null, user: null }, 200);
                }
                return jsonResponse({
                    session: result.session,
                    user: result.user,
                    refreshed: result.refreshed,
                }, 200, result.setCookie ? [result.setCookie] : undefined);
            }
            // 6. Refresh / Rotate Session
            if (method === 'POST' && relativePath === '/session/refresh') {
                const body = await parseJsonBody(request, maxBodyBytes, context?.parsedBody);
                const rotateToken = readOptionalBoolean(body, 'rotateToken');
                const result = await auth.refreshSession({
                    headers: request.headers,
                    ...(rotateToken !== undefined ? { rotateToken } : {}),
                    ...(ipAddress !== undefined ? { ipAddress } : {}),
                    ...(userAgent !== undefined ? { userAgent } : {}),
                });
                return jsonResponse({
                    session: result.session,
                    user: result.user,
                    rotated: result.rotated,
                    ...(exposeTokensInBody && result.token !== undefined ? { token: result.token } : {}),
                }, 200, [result.setCookie]);
            }
            // 7. List Active Sessions
            if (method === 'GET' && relativePath === '/sessions') {
                const sessions = await auth.listSessions({ headers: request.headers });
                return jsonResponse({ sessions }, 200);
            }
            // 8. Revoke Single Session (`DELETE /sessions/:id` or `POST /sessions/revoke`)
            if (method === 'DELETE' && relativePath.startsWith('/sessions/')) {
                const sessionId = decodeURIComponent(relativePath.slice('/sessions/'.length));
                if (!sessionId) {
                    throw new SeaAuthValidationError('VALIDATION_FAILED', 'Session ID is required.');
                }
                const revoked = await auth.revokeSession({ headers: request.headers, sessionId });
                return jsonResponse({ revoked }, 200);
            }
            if (method === 'POST' && relativePath === '/sessions/revoke') {
                const body = await parseJsonBody(request, maxBodyBytes, context?.parsedBody);
                const sessionId = readRequiredString(body, 'sessionId');
                const revoked = await auth.revokeSession({ headers: request.headers, sessionId });
                return jsonResponse({ revoked }, 200);
            }
            // 9. Revoke All Sessions
            if (method === 'POST' && relativePath === '/sessions/revoke-all') {
                const body = await parseJsonBody(request, maxBodyBytes, context?.parsedBody);
                const exceptCurrent = readOptionalBoolean(body, 'exceptCurrent');
                const count = await auth.revokeAllSessions({
                    headers: request.headers,
                    ...(exceptCurrent !== undefined ? { exceptCurrent } : {}),
                });
                return jsonResponse({ revokedCount: count }, 200);
            }
            // 10. Change Password
            if (method === 'POST' && relativePath === '/password/change') {
                const body = await parseJsonBody(request, maxBodyBytes, context?.parsedBody);
                const revokeOtherSessions = readOptionalBoolean(body, 'revokeOtherSessions');
                const result = await auth.changePassword({
                    headers: request.headers,
                    currentPassword: readRequiredString(body, 'currentPassword'),
                    newPassword: readRequiredString(body, 'newPassword'),
                    ...(revokeOtherSessions !== undefined ? { revokeOtherSessions } : {}),
                });
                return jsonResponse({
                    session: result.session,
                    revokedOtherSessions: result.revokedOtherSessions,
                    ...(exposeTokensInBody ? { token: result.token } : {}),
                }, 200, [result.setCookie]);
            }
            // 11. Forgot Password (Anti-Enumeration)
            if (method === 'POST' && relativePath === '/password/forgot') {
                const body = await parseJsonBody(request, maxBodyBytes, context?.parsedBody);
                const redirectTo = readOptionalString(body, 'redirectTo');
                const result = await auth.requestPasswordReset({
                    email: readRequiredString(body, 'email'),
                    ...(redirectTo !== undefined ? { redirectTo } : {}),
                    headers: request.headers,
                    ...(ipAddress !== undefined ? { ipAddress } : {}),
                });
                return jsonResponse(result, 200);
            }
            // 12. Reset Password
            if (method === 'POST' && relativePath === '/password/reset') {
                const body = await parseJsonBody(request, maxBodyBytes, context?.parsedBody);
                const result = await auth.resetPassword({
                    token: readRequiredString(body, 'token'),
                    newPassword: readRequiredString(body, 'newPassword'),
                });
                return jsonResponse(result, 200);
            }
            // 13. Request Email Verification
            if (method === 'POST' && relativePath === '/email/verify/request') {
                const body = await parseJsonBody(request, maxBodyBytes, context?.parsedBody);
                const email = readOptionalString(body, 'email');
                const redirectTo = readOptionalString(body, 'redirectTo');
                const result = await auth.requestEmailVerification({
                    headers: request.headers,
                    ...(email !== undefined ? { email } : {}),
                    ...(redirectTo !== undefined ? { redirectTo } : {}),
                });
                return jsonResponse(result, 200);
            }
            // 14. Verify Email
            if (method === 'POST' && relativePath === '/email/verify') {
                const body = await parseJsonBody(request, maxBodyBytes, context?.parsedBody);
                const result = await auth.verifyEmail({
                    token: readRequiredString(body, 'token'),
                });
                return jsonResponse({ user: result.user }, 200);
            }
            // 15. Update Account
            if (method === 'PATCH' && relativePath === '/account') {
                const body = await parseJsonBody(request, maxBodyBytes, context?.parsedBody);
                const name = body['name'] === null ? null : readOptionalString(body, 'name');
                const metadata = readOptionalRecord(body, 'metadata');
                const user = await auth.updateAccount({
                    headers: request.headers,
                    ...(name !== undefined ? { name } : {}),
                    ...(metadata !== undefined ? { metadata } : {}),
                });
                return jsonResponse({ user }, 200);
            }
            // 16. Delete Account
            if ((method === 'DELETE' && relativePath === '/account') ||
                (method === 'POST' && relativePath === '/account/delete')) {
                const body = await parseJsonBody(request, maxBodyBytes, context?.parsedBody);
                const result = await auth.deleteAccount({
                    headers: request.headers,
                    currentPassword: readRequiredString(body, 'currentPassword'),
                });
                return jsonResponse({ deleted: result.deleted }, 200, [result.clearCookie]);
            }
            // 17. Registered Plugin Routes
            const pluginRoute = auth.matchRoute(method, url.pathname);
            if (pluginRoute) {
                if (pluginRoute.requireAuth) {
                    const current = await auth.getSession({ headers: request.headers });
                    if (!current) {
                        throw new SeaAuthAuthenticationError('AUTH_SESSION_NOT_FOUND');
                    }
                }
                const pluginCtx = Object.freeze({
                    coreVersion: auth.version,
                    config: auth.config,
                    events: auth.events,
                    logger: NOOP_LOGGER,
                    getExtension: (pluginId) => auth.plugins.getExtension(pluginId),
                });
                const rawResult = await pluginRoute.handler(requestCtx, pluginCtx);
                if (rawResult instanceof Response) {
                    applyAuthSecurityHeaders(rawResult.headers);
                    return rawResult;
                }
                return jsonResponse(rawResult ?? { ok: true }, 200);
            }
            return jsonResponse({ error: { code: 'NOT_FOUND', message: 'Authentication route not found.' } }, 404);
        }
        catch (err) {
            if (options.onError) {
                try {
                    await options.onError(err, request);
                }
                catch {
                    // Never allow observer error hooks to mask the sanitized HTTP error response
                }
            }
            if (err instanceof SeaAuthError || err instanceof SeaAuthSecurityError) {
                return errorResponse(err);
            }
            return errorResponse(err);
        }
    };
}
//# sourceMappingURL=handler.js.map