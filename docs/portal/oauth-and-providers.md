---
title: "OAuth 2.0, OIDC & Social Providers"
slug: "oauth-and-providers"
category: "Plugins"
version: "0.1.0"
canonical_url: "https://sea-auth.pages.dev/docs/oauth-and-providers"
markdown_url: "https://sea-auth.pages.dev/docs/oauth-and-providers.md"
topic_bundle: "https://sea-auth.pages.dev/llms-plugins.txt"
api_index: "https://sea-auth.pages.dev/api-index.json"
package: "@sea-auth/oauth"
estimated_tokens: 1579
---
# OAuth 2.0, OIDC & Social Providers

> Add Google, GitHub, Microsoft, Facebook, or custom OIDC sign-in with mandatory PKCE S256, callback handling, and account linking/unlinking.

- **Canonical URL**: https://sea-auth.pages.dev/docs/oauth-and-providers
- **Markdown URL**: https://sea-auth.pages.dev/docs/oauth-and-providers.md
- **Topic Bundle**: https://sea-auth.pages.dev/llms-plugins.txt
- **Category**: Plugins
- **Package**: `@sea-auth/oauth`
- **Package Contract**: https://sea-auth.pages.dev/packages/oauth.md

## 1. Server Configuration & Official Providers

Register oauthPlugin() alongside official provider plugins (@sea-auth/google, @sea-auth/github, @sea-auth/microsoft, @sea-auth/facebook) or custom OAuthProviderConfig entries. Each provider automatically exposes GET /api/auth/oauth/:provider/authorize and GET /api/auth/oauth/:provider/callback.

```ts
// File: src/auth-oauth.ts
import { SeaAuth } from 'sea-auth';
import { oauthPlugin } from '@sea-auth/oauth';
import { googlePlugin } from '@sea-auth/google';
import { githubPlugin } from '@sea-auth/github';
import { microsoftPlugin } from '@sea-auth/microsoft';
import { facebookPlugin } from '@sea-auth/facebook';

export const auth = SeaAuth({
  secret: process.env.SEA_AUTH_SECRET!,
  database: myAdapter, // Must include the canonical sea_auth_accounts repository
  trustedOrigins: ['https://app.example.com'],
  plugins: [
    oauthPlugin({
      allowVerifiedEmailAutoLink: true, // Only links existing accounts when both emails are verified
      stateTtlSeconds: 600,
    }),
    googlePlugin({
      clientId: process.env.GOOGLE_CLIENT_ID!,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET!,
      redirectUri: 'https://app.example.com/api/auth/oauth/google/callback',
    }),
    githubPlugin({
      clientId: process.env.GITHUB_CLIENT_ID!,
      clientSecret: process.env.GITHUB_CLIENT_SECRET!,
      redirectUri: 'https://app.example.com/api/auth/oauth/github/callback',
    }),
    microsoftPlugin({
      clientId: process.env.MICROSOFT_CLIENT_ID!,
      clientSecret: process.env.MICROSOFT_CLIENT_SECRET!,
      tenantId: 'common',
      redirectUri: 'https://app.example.com/api/auth/oauth/microsoft/callback',
    }),
    facebookPlugin({
      clientId: process.env.FACEBOOK_CLIENT_ID!,
      clientSecret: process.env.FACEBOOK_CLIENT_SECRET!,
      redirectUri: 'https://app.example.com/api/auth/oauth/facebook/callback',
    }),
  ],
});
```

## 2. Browser Redirect, Account Linking & Unlinking

```ts
// File: src/oauth-usage.ts (Client Redirect & Server Account Management)
import type { OAuthExtension } from '@sea-auth/oauth';
import { authClient } from './auth-client';
import { auth } from './auth-oauth';

// A. In the browser: redirect the user to the PKCE S256 authorization endpoint
const googleLoginUrl = authClient.oauth.getAuthorizationUrl('google', {
  redirectTo: '/dashboard',
});
// window.location.assign(googleLoginUrl);

// B. On the server: list or unlink linked OAuth accounts for an authenticated user
const oauth = auth.getExtension<OAuthExtension>('oauth')!;

// List all external accounts linked to a user
const linkedAccounts = await oauth.listAccounts(currentUserId);

// Explicitly generate an account-linking URL for an already signed-in user
const linkGoogle = await oauth.createAuthorizationUrl({
  providerId: 'google',
  linkUserId: currentUserId,
  redirectTo: '/settings/accounts',
});

// Unlink an external provider (safely throws if it is the user's sole sign-in method)
await oauth.unlinkAccount(currentUserId, 'github', githubAccountId);
```

## 3. Security Invariants

- PKCE S256 is mandatory on every authorization flow; single-use hashed state and nonce are bound strictly to providerId to block provider mix-up attacks.
- OIDC ID tokens are verified asymmetrically using Web Crypto JWKS (RS256/ES256/PS256); alg: "none" is unconditionally rejected.
- Microsoft (@sea-auth/microsoft) supports tenant configuration, and Facebook (@sea-auth/facebook) signs Graph API calls with HMAC-SHA256 appsecret_proof.
- Account unlinking rejects requests that would lock a user out without a password or another linked provider.

## Verified Exports & Anti-Hallucination Guardrails

- ONLY import symbols that appear in the Verified Exports list or in https://sea-auth.pages.dev/api-index.json.
- NEVER use subpath imports such as "sea-auth/client", "sea-auth/react", or "sea-auth/adapters/*"; every Sea Auth package exports exclusively from its package root (".").
- NEVER mix Better Auth (`betterAuth()`, `auth.api.getSession`), NextAuth (`NextAuth()`), or Lucia (`new Lucia()`) APIs into Sea Auth code.
- For this topic, install and import directly from `@sea-auth/oauth` (v0.1.0).
- Verified symbols for this page: `assertSafeProviderUrl`, `base64UrlToBytes`, `computePkceChallengeS256`, `createMemoryOAuthStateStore`, `generatePkcePair`, `oauthPlugin`, `verifyOidcIdToken`, `verifyPkceS256`.

### Verified Runtime Exports from `@sea-auth/oauth@0.1.0` (extracted from `.d.ts`)

| Symbol | Kind | Signature |
| --- | --- | --- |
| `assertSafeProviderUrl` | `function` | `function assertSafeProviderUrl(rawUrl: string, allowLocalhost?: boolean): URL` |
| `base64UrlToBytes` | `function` | `function base64UrlToBytes(input: string): Uint8Array` |
| `computePkceChallengeS256` | `function` | `function computePkceChallengeS256(codeVerifier: string): Promise<string>` |
| `createMemoryOAuthStateStore` | `function` | `function createMemoryOAuthStateStore(): OAuthStateStore` |
| `generatePkcePair` | `function` | `function generatePkcePair(): Promise<PkcePair>` |
| `oauthPlugin` | `function` | `function oauthPlugin(options?: OAuthPluginOptions): SeaAuthPlugin<'oauth', OAuthPluginOptions, OAuthExtension>` |
| `verifyOidcIdToken` | `function` | `function verifyOidcIdToken(options: VerifyOidcIdTokenOptions): Promise<VerifiedOidcClaims>` |
| `verifyPkceS256` | `function` | `function verifyPkceS256(codeVerifier: string, expectedChallenge: string): Promise<boolean>` |
