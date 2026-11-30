import { SeaAuthSecurityError } from '../errors/sea-auth-error';
import { readHeader, type HeadersInput } from './cookies';
import { constantTimeEqual, generateSecureToken } from './crypto';

/**
 * Validates that a mutating request originates from a trusted origin or same-origin host.
 * Mitigates cross-site request forgery (CSRF) alongside SameSite cookies.
 */
export function validateRequestOrigin(
  headers: HeadersInput,
  trustedOrigins: readonly string[]
): void {
  const secFetchSite = readHeader(headers, 'sec-fetch-site')?.toLowerCase();
  const origin = readHeader(headers, 'origin')?.trim();

  if (origin === 'null') {
    throw new SeaAuthSecurityError(
      'SECURITY_ORIGIN_NOT_TRUSTED',
      'Requests with opaque "null" Origin header are rejected.'
    );
  }

  if (origin) {
    let parsedOrigin: URL;
    try {
      parsedOrigin = new URL(origin);
    } catch {
      throw new SeaAuthSecurityError(
        'SECURITY_ORIGIN_NOT_TRUSTED',
        'Malformed Origin header.'
      );
    }

    if (trustedOrigins.includes(parsedOrigin.origin)) {
      return;
    }

    const host = readHeader(headers, 'x-forwarded-host') ?? readHeader(headers, 'host');
    const proto = readHeader(headers, 'x-forwarded-proto') ?? parsedOrigin.protocol.replace(/:$/, '');
    if (host) {
      const expectedOrigin = `${proto}://${host}`;
      if (parsedOrigin.origin === expectedOrigin) {
        return;
      }
    }

    throw new SeaAuthSecurityError(
      'SECURITY_ORIGIN_NOT_TRUSTED',
      `Request origin "${parsedOrigin.origin}" is not trusted.`
    );
  }

  if (secFetchSite === 'cross-site') {
    throw new SeaAuthSecurityError(
      'SECURITY_CSRF_FAILED',
      'Cross-site browser request blocked by Sec-Fetch-Site policy.'
    );
  }
}

/**
 * Strictly validates redirect destinations against open-redirect attacks.
 * Allows only relative root paths (e.g., `/dashboard`) or explicit origins in `trustedOrigins`.
 */
export function validateRedirectUrl(
  redirectTo: string,
  trustedOrigins: readonly string[]
): string {
  const trimmed = redirectTo.trim();
  if (trimmed.length === 0) {
    throw new SeaAuthSecurityError(
      'SECURITY_OPEN_REDIRECT_BLOCKED',
      'Redirect URL cannot be empty.'
    );
  }

  // Block control chars and backslashes that browsers normalize to forward slashes
  if (/[\u0000-\u001F\u007F\\]/.test(trimmed)) {
    throw new SeaAuthSecurityError(
      'SECURITY_OPEN_REDIRECT_BLOCKED',
      'Redirect URL contains disallowed characters.'
    );
  }

  // Allow safe relative paths starting with a single "/" (rejecting protocol-relative "//evil.com")
  if (trimmed.startsWith('/')) {
    if (trimmed.startsWith('//') || trimmed.startsWith('/\\')) {
      throw new SeaAuthSecurityError(
        'SECURITY_OPEN_REDIRECT_BLOCKED',
        'Protocol-relative redirect URLs are prohibited.'
      );
    }
    return trimmed;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new SeaAuthSecurityError(
      'SECURITY_OPEN_REDIRECT_BLOCKED',
      'Malformed redirect URL.'
    );
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new SeaAuthSecurityError(
      'SECURITY_OPEN_REDIRECT_BLOCKED',
      `Disallowed redirect protocol "${parsed.protocol}".`
    );
  }

  if (parsed.username !== '' || parsed.password !== '') {
    throw new SeaAuthSecurityError(
      'SECURITY_OPEN_REDIRECT_BLOCKED',
      'Redirect URLs must not contain embedded credentials.'
    );
  }

  if (!trustedOrigins.includes(parsed.origin)) {
    throw new SeaAuthSecurityError(
      'SECURITY_OPEN_REDIRECT_BLOCKED',
      `Redirect origin "${parsed.origin}" is not in trustedOrigins.`
    );
  }

  return parsed.toString();
}

/**
 * Generates a 256-bit cryptographically random CSRF token.
 */
export function generateCsrfToken(): string {
  return generateSecureToken(32);
}

/**
 * Verifies a double-submit or synchronizer CSRF token pair in constant time.
 */
export function verifyCsrfToken(
  expectedToken: string | undefined,
  providedToken: string | undefined
): void {
  if (
    !expectedToken ||
    !providedToken ||
    expectedToken.length < 32 ||
    !constantTimeEqual(expectedToken, providedToken)
  ) {
    throw new SeaAuthSecurityError(
      'SECURITY_CSRF_FAILED',
      'CSRF token validation failed.'
    );
  }
}
