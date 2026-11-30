export interface VerifiedOidcClaims {
    readonly sub: string;
    readonly iss: string;
    readonly aud: string | readonly string[];
    readonly exp: number;
    readonly iat?: number;
    readonly nonce?: string;
    readonly email?: string;
    readonly email_verified?: boolean;
    readonly name?: string;
    readonly picture?: string;
    readonly [key: string]: unknown;
}
export interface VerifyOidcIdTokenOptions {
    readonly idToken: string;
    readonly expectedIssuer: string;
    readonly expectedAudience: string;
    readonly expectedNonce: string;
    readonly jwksUri?: string;
    readonly staticKeys?: readonly JsonWebKey[];
    readonly fetchImpl?: typeof fetch;
    readonly allowLocalhost?: boolean;
    readonly nowSeconds?: number;
}
/**
 * Cryptographically verifies an OpenID Connect ID Token (JWT):
 * - Enforces asymmetric allowlist (`RS256`, `ES256`, `PS256`); blocks `alg: "none"` & HMAC confusion.
 * - Verifies cryptographic signature against JWKS via Web Crypto API.
 * - Strictly validates `iss`, `aud`, `exp`, `nbf`, `sub`, and constant-time `nonce`.
 */
export declare function verifyOidcIdToken(options: VerifyOidcIdTokenOptions): Promise<VerifiedOidcClaims>;
//# sourceMappingURL=oidc.d.ts.map