import { type SeaAuthPlugin } from 'sea-auth';
import type { OAuthExtension, OAuthPluginOptions, OAuthStateStore } from './types';
export { assertSafeProviderUrl, base64UrlToBytes, computePkceChallengeS256, generatePkcePair, verifyPkceS256, type PkcePair, } from './pkce';
export { verifyOidcIdToken, type VerifiedOidcClaims, type VerifyOidcIdTokenOptions, } from './oidc';
export type { OAuthAccountSummary, OAuthCallbackInput, OAuthCallbackResult, OAuthExtension, OAuthPluginOptions, OAuthProviderConfig, OAuthStartInput, OAuthStartResult, OAuthStateRecord, OAuthStateStore, OAuthTokenResponse, OAuthUserProfile, } from './types';
/**
 * Default in-memory OAuth state/PKCE/nonce store with atomic single-use consumption.
 */
export declare function createMemoryOAuthStateStore(): OAuthStateStore;
/**
 * Official OAuth 2.0 + OpenID Connect (OIDC) plugin for Sea Auth.
 *
 * Security invariants:
 * - Mandatory PKCE S256 (rejects downgrade).
 * - Single-use hashed server-side `state` + `nonce` binding.
 * - Asymmetric JWKS ID token verification (`RS256`, `ES256`, `PS256`; blocks `alg: "none"`).
 * - Never auto-links accounts on unverified email addresses.
 * - Refuses to unlink a user's sole authentication method (prevents accidental lockout).
 */
export declare function oauthPlugin(options?: OAuthPluginOptions): SeaAuthPlugin<'oauth', OAuthPluginOptions, OAuthExtension>;
//# sourceMappingURL=index.d.ts.map