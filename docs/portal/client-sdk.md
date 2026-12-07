---
title: "Client SDK (@sea-auth/client)"
slug: "client-sdk"
category: "Client SDK & CLI"
version: "0.1.0"
canonical_url: "https://sea-auth.pages.dev/docs/client-sdk"
markdown_url: "https://sea-auth.pages.dev/docs/client-sdk.md"
topic_bundle: "https://sea-auth.pages.dev/llms-frontend.txt"
api_index: "https://sea-auth.pages.dev/api-index.json"
package: "@sea-auth/client"
estimated_tokens: 1570
---
# Client SDK (@sea-auth/client)

> Zero-dependency, cookie-first, SSR-safe Fetch client SDK with reactive session state and full plugin support.

- **Canonical URL**: https://sea-auth.pages.dev/docs/client-sdk
- **Markdown URL**: https://sea-auth.pages.dev/docs/client-sdk.md
- **Topic Bundle**: https://sea-auth.pages.dev/llms-frontend.txt
- **Category**: Client SDK & CLI
- **Package**: `@sea-auth/client`
- **Package Contract**: https://sea-auth.pages.dev/packages/client.md

## Cookie-First & SSR-Safe by Default

@sea-auth/client has zero runtime dependencies and uses Web Standard Fetch. It defaults to credentials: "include", sends X-Requested-With: SeaAuthClient, and never stores session tokens in localStorage or sessionStorage.

```ts
// File: src/lib/auth-client.ts
import { createAuthClient, unwrapResult } from '@sea-auth/client';

export const authClient = createAuthClient({
  basePath: '/api/auth',
});

// Ergonomic { data, error } result tuple
const { data, error } = await authClient.signIn({
  email: 'ada@example.com',
  password: 'CorrectHorseBatteryStaple!2026',
});

// Or unwrap directly when you prefer exception flow
const session = unwrapResult(await authClient.getSession());

// Framework-agnostic reactive session store (React useSyncExternalStore, Svelte, Vue)
const unsubscribe = authClient.session.subscribe((snapshot) => {
  console.log(snapshot.status, snapshot.user?.email);
});
```

## SSR Cookie Forwarding, React Hook & Mobile Bearer Mode

```ts
// File: src/lib/use-session.ts (React useSyncExternalStore & SSR Client)
import { useSyncExternalStore } from 'react';
import { createAuthClient, createClientPlugin } from '@sea-auth/client';

export const authClient = createAuthClient({
  basePath: '/api/auth',
});

// 1. React 18/19 hook using the built-in reactive session store
export function useSeaAuthSession() {
  return useSyncExternalStore(
    authClient.session.subscribe,
    authClient.session.getSnapshot,
    authClient.session.getSnapshot
  );
}

// 2. Optional Bearer Token mode for Mobile (React Native) / CLI clients
// (Requires session: { allowBearerToken: true } on the SeaAuth server config)
// authClient.setBearerToken(signedInToken);

// 3. SSR request-scoped client with automatic cookie forwarding & custom plugin
const pingPlugin = createClientPlugin({
  id: 'diagnostics',
  create: (transport) => ({
    health: () => transport.request<{ readonly ok: boolean }>('GET', '/health'),
  }),
});

export function createSsrClient(request: Request, customFetch = fetch) {
  return createAuthClient({
    baseURL: new URL(request.url).origin,
    fetch: customFetch,
    headers: () => {
      const cookie = request.headers.get('cookie');
      return cookie ? { cookie } : {};
    },
    plugins: [pingPlugin],
  });
}
```

| Client Namespace | Available Methods |
| --- | --- |
| Core Auth | signUp, signIn, signOut, getSession, refreshSession, listSessions, revokeSession, revokeAllSessions, health |
| Account & Password | updateAccount, deleteAccount, changePassword, forgotPassword, resetPassword, requestEmailVerification, verifyEmail |
| authClient.oauth | getAuthorizationUrl(provider, { redirectTo? }) |
| authClient.magicLink | request({ email, redirectTo? }), verify({ token }) |
| authClient.otp | sendEmail, verifyEmail, sendPhone, verifyPhone |
| authClient.twoFactor | setup(), verifySetup({ code }), verify({ challengeToken, code }), disable({ code }) |
| authClient.passkey | getRegistrationOptions(), verifyRegistration(input), getAuthenticationOptions(input?), verifyAuthentication(input), list() |
| authClient.rbac | listOrganizations(), createOrganization(input), check(input), addMember(input), acceptInvitation({ token }) |

## Verified Exports & Anti-Hallucination Guardrails

- ONLY import symbols that appear in the Verified Exports list or in https://sea-auth.pages.dev/api-index.json.
- NEVER use subpath imports such as "sea-auth/client", "sea-auth/react", or "sea-auth/adapters/*"; every Sea Auth package exports exclusively from its package root (".").
- NEVER mix Better Auth (`betterAuth()`, `auth.api.getSession`), NextAuth (`NextAuth()`), or Lucia (`new Lucia()`) APIs into Sea Auth code.
- For this topic, install and import directly from `@sea-auth/client` (v0.1.0).
- Verified symbols for this page: `createAuthClient`, `createClientPlugin`, `createFetchTransport`, `isSeaAuthClientError`, `normalizeBasePath`, `normalizeBaseUrl`, `parseServerErrorPayload`, `SeaAuthClientError`, `unwrapResult`.
- Use `createAuthClient` from `@sea-auth/client` (NOT `createSeaAuthClient`) and `useSeaAuth` from `@sea-auth/react` (NOT `useAuth`).

### Verified Runtime Exports from `@sea-auth/client@0.1.0` (extracted from `.d.ts`)

| Symbol | Kind | Signature |
| --- | --- | --- |
| `createAuthClient` | `function` | `function createAuthClient<const TPlugins extends readonly SeaAuthClientPlugin[] = readonly []>(options?: SeaAuthClientOptions<TPlugins>): SeaAuthClient<TPlugins>` |
| `createClientPlugin` | `function` | `function createClientPlugin<TId extends string, TExtension extends Readonly<Record<string, unknown>>>(plugin: SeaAuthClientPlugin<TId, TExtension>): SeaAuthClientPlugin<TId, TExtension>` |
| `createFetchTransport` | `function` | `function createFetchTransport(options?: SeaAuthClientOptions): ClientFetchTransport` |
| `isSeaAuthClientError` | `function` | `function isSeaAuthClientError(value: unknown): value is SeaAuthClientError` |
| `normalizeBasePath` | `function` | `function normalizeBasePath(basePath?: string): string` |
| `normalizeBaseUrl` | `function` | `function normalizeBaseUrl(baseURL?: string): string` |
| `parseServerErrorPayload` | `function` | `function parseServerErrorPayload(status: number, payload: unknown, fallbackMessage?: string): SeaAuthClientError` |
| `SeaAuthClientError` | `class` | `class SeaAuthClientError extends Error` |
| `unwrapResult` | `function` | `function unwrapResult<T>(result: AuthClientResult<T>): T` |
