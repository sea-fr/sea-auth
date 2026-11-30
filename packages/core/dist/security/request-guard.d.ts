import { type HeadersInput } from './cookies';
/**
 * Validates that a mutating request originates from a trusted origin or same-origin host.
 * Mitigates cross-site request forgery (CSRF) alongside SameSite cookies.
 */
export declare function validateRequestOrigin(headers: HeadersInput, trustedOrigins: readonly string[]): void;
/**
 * Strictly validates redirect destinations against open-redirect attacks.
 * Allows only relative root paths (e.g., `/dashboard`) or explicit origins in `trustedOrigins`.
 */
export declare function validateRedirectUrl(redirectTo: string, trustedOrigins: readonly string[]): string;
/**
 * Generates a 256-bit cryptographically random CSRF token.
 */
export declare function generateCsrfToken(): string;
/**
 * Verifies a double-submit or synchronizer CSRF token pair in constant time.
 */
export declare function verifyCsrfToken(expectedToken: string | undefined, providedToken: string | undefined): void;
//# sourceMappingURL=request-guard.d.ts.map