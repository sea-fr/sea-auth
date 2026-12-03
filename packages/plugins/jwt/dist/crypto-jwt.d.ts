import type { JwtAccessTokenClaims, JwtSigningAlgorithm, ManagedSigningKey, PublicJsonWebKey, RemoteJwksVerifierOptions } from './types';
export declare function assertSafeJwksUrl(rawUrl: string, allowLocalhost?: boolean): URL;
export declare function generateManagedSigningKey(options: {
    readonly alg: JwtSigningAlgorithm;
    readonly rotationIntervalSeconds: number;
    readonly gracePeriodSeconds: number;
    readonly now?: Date;
}): Promise<ManagedSigningKey>;
export declare function signJwtAccessToken(key: ManagedSigningKey, claims: JwtAccessTokenClaims): Promise<string>;
export interface VerifyWithPublicKeysParams {
    readonly token: string;
    readonly keys: readonly PublicJsonWebKey[];
    readonly expectedIssuer?: string;
    readonly expectedAudience?: string;
    readonly allowedAlgorithms?: readonly JwtSigningAlgorithm[];
    readonly clockSkewSeconds?: number;
    readonly nowSeconds?: number;
}
/**
 * Cryptographically verifies a compact JWT access token against an explicit trusted public JWKS.
 * Enforces asymmetric allowlist (`EdDSA` / `ES256`), rejects `alg: "none"`, HMAC confusion, and
 * untrusted header key injection (`jwk`, `jku`, `x5u`, `x5c`).
 */
export declare function verifyJwtAccessToken(params: VerifyWithPublicKeysParams): Promise<JwtAccessTokenClaims>;
/**
 * Standalone remote JWKS verifier for downstream microservices and Edge workers.
 * Caches public JWKS keys with cooldown-protected key-miss refresh and strict SSRF URL checks.
 */
export declare function createRemoteJwksVerifier(options: RemoteJwksVerifierOptions): {
    verify(token: string, nowSeconds?: number): Promise<JwtAccessTokenClaims>;
    refreshKeys(): Promise<readonly PublicJsonWebKey[]>;
};
//# sourceMappingURL=crypto-jwt.d.ts.map