import { readHeader } from 'sea-auth';
/**
 * Safely extracts a client IP address. Only trusts proxy forwarding headers when `trustProxy` is true.
 */
export function extractClientIp(headers, fallbackIp, trustProxy = false) {
    if (trustProxy && headers) {
        const xff = readHeader(headers, 'x-forwarded-for');
        if (xff) {
            const first = xff.split(',')[0]?.trim();
            if (first && first.length <= 64)
                return first;
        }
        const realIp = readHeader(headers, 'x-real-ip')?.trim();
        if (realIp && realIp.length <= 64)
            return realIp;
    }
    if (fallbackIp && fallbackIp.trim().length > 0) {
        return fallbackIp.trim();
    }
    return undefined;
}
/**
 * Applies OWASP-recommended security headers for authentication endpoints (no caching, no MIME sniffing).
 */
export function applyAuthSecurityHeaders(headers) {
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
    }
    else if (!existingVary.toLowerCase().includes('cookie')) {
        headers.set('vary', `${existingVary}, Cookie`);
    }
}
/**
 * Checks whether a pathname belongs to Sea Auth's configured `basePath` (exact match or sub-route).
 */
export function isAuthBasePath(pathname, basePath) {
    const normalizedBase = basePath.endsWith('/') && basePath.length > 1 ? basePath.slice(0, -1) : basePath;
    return pathname === normalizedBase || pathname.startsWith(`${normalizedBase}/`);
}
/**
 * Appends a `Set-Cookie` header onto a Web Standard `Response` safely (handling immutable responses).
 */
export function appendSetCookieToResponse(response, setCookie) {
    try {
        response.headers.append('set-cookie', setCookie);
        return response;
    }
    catch {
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
export async function resolveRequestAuth(auth, headers, options) {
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
//# sourceMappingURL=context.js.map