export interface PkcePair {
    readonly codeVerifier: string;
    readonly codeChallenge: string;
    readonly codeChallengeMethod: 'S256';
}
/**
 * Decodes RFC 4648 Section 5 Base64URL string into raw bytes.
 */
export declare function base64UrlToBytes(input: string): Uint8Array;
/**
 * Computes RFC 7636 PKCE S256 `code_challenge` from `code_verifier` via Web Crypto SHA-256.
 */
export declare function computePkceChallengeS256(codeVerifier: string): Promise<string>;
/**
 * Generates a high-entropy 256-bit PKCE S256 verifier/challenge pair.
 */
export declare function generatePkcePair(): Promise<PkcePair>;
/**
 * Constant-time verification of a PKCE S256 verifier against a challenge.
 */
export declare function verifyPkceS256(codeVerifier: string, expectedChallenge: string): Promise<boolean>;
/**
 * Validates outbound OAuth/OIDC provider URLs (token, userinfo, JWKS) against SSRF:
 * enforces HTTPS and blocks loopback, link-local metadata (`169.254.169.254`), and private ranges.
 */
export declare function assertSafeProviderUrl(rawUrl: string, allowLocalhost?: boolean): URL;
//# sourceMappingURL=pkce.d.ts.map