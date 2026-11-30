import type { MaybePromise, PublicSession, PublicUser } from 'sea-auth';
export interface OAuthTokenResponse {
    readonly accessToken: string;
    readonly tokenType?: string;
    readonly refreshToken?: string;
    readonly idToken?: string;
    readonly scope?: string;
    readonly expiresIn?: number;
}
export interface OAuthUserProfile {
    /** Stable provider-scoped subject identifier (`sub` or provider user ID). */
    readonly accountId: string;
    readonly email: string | null;
    /** Must only be `true` when the upstream provider explicitly verified email ownership. */
    readonly emailVerified: boolean;
    readonly name: string | null;
    readonly avatarUrl?: string | null;
    readonly raw?: Readonly<Record<string, unknown>>;
}
export interface OAuthProviderConfig {
    readonly id: string;
    readonly name: string;
    readonly clientId: string;
    readonly clientSecret?: string;
    readonly authorizationUrl: string;
    readonly tokenUrl: string;
    readonly userInfoUrl?: string;
    /** OIDC issuer URL (required when validating `id_token` claims). */
    readonly issuer?: string;
    /** OIDC JWKS endpoint URL for asymmetric ID token signature verification. */
    readonly jwksUri?: string;
    readonly redirectUri: string;
    readonly scopes: readonly string[];
    /** Extra authorization URL query params (e.g. `prompt`, `access_type`, `hd`). */
    readonly authorizationParams?: Readonly<Record<string, string>>;
    /** Extra token exchange parameters or custom profile normalizer. */
    readonly tokenAuthMethod?: 'client_secret_post' | 'client_secret_basic';
    /** When `true` (default for OIDC providers with `issuer` + `jwksUri`), strictly verifies `id_token`. */
    readonly oidc?: boolean;
    /** Custom profile fetcher/normalizer (e.g. GitHub `/user/emails` fallback). */
    readonly fetchUserProfile?: (tokens: OAuthTokenResponse, fetchImpl: typeof fetch) => Promise<OAuthUserProfile>;
}
export interface OAuthStateRecord {
    readonly stateHash: string;
    readonly providerId: string;
    readonly codeVerifier: string;
    readonly nonce: string;
    readonly redirectUri: string;
    readonly redirectTo?: string;
    /** Present when initiating an authenticated account-linking flow. */
    readonly linkUserId?: string;
    readonly expiresAt: Date;
}
export interface OAuthStateStore {
    set(record: OAuthStateRecord): MaybePromise<void>;
    /** Atomically consumes and deletes the state record (returns null if missing or expired). */
    consume(stateHash: string, now: Date): MaybePromise<OAuthStateRecord | null>;
}
export interface OAuthAccountSummary {
    readonly id: string;
    readonly providerId: string;
    readonly accountId: string;
    readonly scope: string | null;
    readonly createdAt: Date;
}
export interface OAuthStartInput {
    readonly providerId: string;
    readonly redirectTo?: string;
    /** When supplied, binds the OAuth transaction to link onto this authenticated user ID. */
    readonly linkUserId?: string;
}
export interface OAuthStartResult {
    readonly url: string;
    readonly state: string;
    readonly expiresAt: Date;
}
export interface OAuthCallbackInput {
    readonly providerId: string;
    readonly code: string;
    readonly state: string;
    readonly ipAddress?: string;
    readonly userAgent?: string;
}
export interface OAuthCallbackResult {
    readonly user: PublicUser;
    readonly session: PublicSession;
    readonly token: string;
    readonly setCookie: string;
    readonly isNewUser: boolean;
    readonly linkedAccount: OAuthAccountSummary;
    readonly redirectTo?: string;
}
export interface OAuthPluginOptions {
    readonly providers?: readonly OAuthProviderConfig[];
    readonly stateStore?: OAuthStateStore;
    /** State/PKCE transaction TTL in seconds. Default: 600 (10 minutes). */
    readonly stateTtlSeconds?: number;
    /**
     * Auto-link an OAuth sign-in to an existing local user ONLY when BOTH the local account
     * and the upstream OAuth provider have verified email ownership. Default: `false` (strictest).
     */
    readonly allowVerifiedEmailAutoLink?: boolean;
    /** Custom `fetch` implementation (useful for testing or custom TLS/proxy agents). */
    readonly fetch?: typeof fetch;
    /**
     * Optional static JWK set keyed by providerId for deterministic offline/unit verification.
     * Production deployments fetch live JWKS over HTTPS from `provider.jwksUri`.
     */
    readonly staticJwks?: Readonly<Record<string, readonly JsonWebKey[]>>;
    /** Allow loopback URLs strictly for local/test environments. Default: `false`. */
    readonly allowLocalhostEndpoints?: boolean;
}
export type OAuthExtension = {
    registerProvider(provider: OAuthProviderConfig): void;
    getProvider(providerId: string): OAuthProviderConfig | undefined;
    listProviders(): readonly string[];
    createAuthorizationUrl(input: OAuthStartInput): Promise<OAuthStartResult>;
    handleCallback(input: OAuthCallbackInput): Promise<OAuthCallbackResult>;
    listAccounts(userId: string): Promise<readonly OAuthAccountSummary[]>;
    unlinkAccount(userId: string, providerId: string, accountId: string): Promise<boolean>;
};
//# sourceMappingURL=types.d.ts.map