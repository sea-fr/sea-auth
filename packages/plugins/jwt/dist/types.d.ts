import type { MaybePromise } from 'sea-auth';
export type JwtSigningAlgorithm = 'EdDSA' | 'ES256';
export type ManagedKeyStatus = 'active' | 'verify_only' | 'retired';
export interface PublicJsonWebKey {
    readonly kty: 'OKP' | 'EC';
    readonly crv: 'Ed25519' | 'P-256';
    readonly x: string;
    readonly y?: string;
    readonly kid: string;
    readonly use: 'sig';
    readonly alg: JwtSigningAlgorithm;
}
export interface ManagedSigningKey {
    readonly kid: string;
    readonly alg: JwtSigningAlgorithm;
    readonly status: ManagedKeyStatus;
    readonly publicJwk: PublicJsonWebKey;
    readonly privateJwk: JsonWebKey;
    readonly createdAt: Date;
    readonly rotateAfterAt: Date;
    readonly expiresAt: Date;
}
export interface JwksDocument {
    readonly keys: readonly PublicJsonWebKey[];
}
export interface JwtKeyStore {
    listKeys(): MaybePromise<readonly ManagedSigningKey[]>;
    saveKey(key: ManagedSigningKey): MaybePromise<void>;
    deleteKey(kid: string): MaybePromise<void>;
}
export interface JwtAccessTokenClaims {
    readonly sub: string;
    readonly iss: string;
    readonly aud: string | readonly string[];
    readonly exp: number;
    readonly iat: number;
    readonly nbf?: number;
    readonly jti: string;
    readonly sid?: string;
    readonly email?: string;
    readonly org_id?: string;
    readonly scope?: string;
    readonly [key: string]: unknown;
}
export interface IssueJwtInput {
    readonly subject: string;
    readonly sessionId?: string;
    readonly email?: string;
    readonly organizationId?: string;
    readonly scope?: string;
    readonly audience?: string | readonly string[];
    readonly claims?: Readonly<Record<string, unknown>>;
    readonly expiresInSeconds?: number;
}
export interface IssueJwtResult {
    readonly token: string;
    readonly tokenType: 'Bearer';
    readonly expiresIn: number;
    readonly expiresAt: Date;
    readonly kid: string;
    readonly alg: JwtSigningAlgorithm;
    readonly jti: string;
}
export interface VerifyJwtOptions {
    readonly token: string;
    readonly expectedIssuer?: string;
    readonly expectedAudience?: string;
    readonly allowedAlgorithms?: readonly JwtSigningAlgorithm[];
    readonly clockSkewSeconds?: number;
    readonly nowSeconds?: number;
}
export interface RemoteJwksVerifierOptions {
    readonly jwksUri: string;
    readonly expectedIssuer: string;
    readonly expectedAudience: string;
    readonly allowedAlgorithms?: readonly JwtSigningAlgorithm[];
    readonly clockSkewSeconds?: number;
    readonly cacheTtlSeconds?: number;
    readonly fetchImpl?: typeof fetch;
    readonly allowLocalhost?: boolean;
}
export interface JwtPluginOptions {
    /** Signing algorithm for newly rotated keys. Default: `'EdDSA'`. */
    readonly algorithm?: JwtSigningAlgorithm;
    /** Additional algorithms still accepted when verifying grace-period tokens. */
    readonly acceptedAlgorithms?: readonly JwtSigningAlgorithm[];
    /** JWT `iss` claim. Defaults to first `trustedOrigin` or `'https://sea-auth.local'`. */
    readonly issuer?: string;
    /** Default JWT `aud` claim. Defaults to `'sea-auth-api'`. */
    readonly audience?: string | readonly string[];
    /** Access token lifetime in seconds. Default: `900` (15 minutes). */
    readonly accessTokenTtlSeconds?: number;
    /** Key rotation interval in seconds. Default: `604800` (7 days). */
    readonly rotationIntervalSeconds?: number;
    /** Overlap retention window after rotation so in-flight tokens verify cleanly. Default: `3600` (1 hour). */
    readonly gracePeriodSeconds?: number;
    /** Clock skew tolerance in seconds when validating `exp` / `nbf`. Default: `15`. */
    readonly clockSkewSeconds?: number;
    /** Custom persistence store for signing keys (defaults to in-memory). */
    readonly keyStore?: JwtKeyStore;
    /** Optional dynamic custom claims resolver called on `POST /jwt/token`. */
    readonly defineClaims?: (ctx: {
        readonly userId: string;
        readonly email: string;
        readonly sessionId: string;
    }) => MaybePromise<Readonly<Record<string, unknown>>>;
    /** Optional authorization guard for `POST /jwt/rotate`. Defaults to requiring authenticated user. */
    readonly canRotateKeys?: (userId: string) => MaybePromise<boolean>;
    /** Whether to mount HTTP routes (`/.well-known/jwks.json`, `/jwt/token`, `/jwt/verify`, `/jwt/rotate`). Default: `true`. */
    readonly enableRoutes?: boolean;
}
export type JwtExtension = {
    issueToken(input: IssueJwtInput): Promise<IssueJwtResult>;
    verifyToken(input: VerifyJwtOptions | string): Promise<JwtAccessTokenClaims>;
    getJwks(forceRotateCheck?: boolean): Promise<JwksDocument>;
    rotateKeys(): Promise<{
        readonly activeKey: PublicJsonWebKey;
        readonly totalKeys: number;
    }>;
};
//# sourceMappingURL=types.d.ts.map