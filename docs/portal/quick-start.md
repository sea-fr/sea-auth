---
title: "Quick Start"
slug: "quick-start"
category: "Getting Started"
version: "0.1.0"
canonical_url: "https://sea-auth.pages.dev/docs/quick-start"
markdown_url: "https://sea-auth.pages.dev/docs/quick-start.md"
topic_bundle: "https://sea-auth.pages.dev/llms-core.txt"
api_index: "https://sea-auth.pages.dev/api-index.json"
package: "sea-auth"
estimated_tokens: 1785
---
# Quick Start

> Initialize Sea Auth, create a user, sign in, verify a session, and mount HTTP authentication routes in under five minutes.

- **Canonical URL**: https://sea-auth.pages.dev/docs/quick-start
- **Markdown URL**: https://sea-auth.pages.dev/docs/quick-start.md
- **Topic Bundle**: https://sea-auth.pages.dev/llms-core.txt
- **Category**: Getting Started
- **Package**: `sea-auth`
- **Package Contract**: https://sea-auth.pages.dev/packages/sea-auth.md

## 1. Configure the Core Engine

```ts
// File: src/auth.ts
import { SeaAuth, createMemoryAdapter } from 'sea-auth';

const secret = process.env.SEA_AUTH_SECRET;
if (!secret || secret.length < 32) {
  throw new Error('SEA_AUTH_SECRET must be at least 32 random characters.');
}

export const auth = SeaAuth({
  secret,
  basePath: '/api/auth',
  trustedOrigins: [process.env.APP_URL ?? 'http://localhost:3000'],
  database: createMemoryAdapter(), // Swap with @sea-auth/postgres, @sea-auth/drizzle, etc.
});
```

> **Production persistence**: createMemoryAdapter() is intended for local development and tests. Always pass a persistent database adapter (native driver, Drizzle, or Prisma) in production.

## 2. Execute Your First Authentication Flow

```ts
// File: src/example-flow.ts
import { auth } from './auth';

await auth.init();

const signedUp = await auth.signUp({
  email: 'ada@example.com',
  password: 'CorrectHorseBatteryStaple!2026',
  name: 'Ada Lovelace',
});

// Verify the issued server-side session token
const verified = await auth.getSession({ token: signedUp.token });
console.log(verified?.user.email, verified?.session.id);

// Revoke the session cleanly
await auth.signOut({ token: signedUp.token });
```

## 3. Expose HTTP Endpoints & Connect the Client SDK

```ts
// File: src/auth-client.ts
import { createAuthClient } from '@sea-auth/client';

export const authClient = createAuthClient({
  basePath: '/api/auth',
  credentials: 'include',
});

const { data, error } = await authClient.signIn({
  email: 'ada@example.com',
  password: 'CorrectHorseBatteryStaple!2026',
});
```

## Verified Exports & Anti-Hallucination Guardrails

- ONLY import symbols that appear in the Verified Exports list or in https://sea-auth.pages.dev/api-index.json.
- NEVER use subpath imports such as "sea-auth/client", "sea-auth/react", or "sea-auth/adapters/*"; every Sea Auth package exports exclusively from its package root (".").
- NEVER mix Better Auth (`betterAuth()`, `auth.api.getSession`), NextAuth (`NextAuth()`), or Lucia (`new Lucia()`) APIs into Sea Auth code.
- For this topic, install and import directly from `sea-auth` (v0.1.0).
- Verified symbols for this page: `Argon2idPasswordHasher`, `base64ToBytes`, `BruteForceGuard`, `bytesToBase64`, `bytesToBase64Url`, `constantTimeEqual`, `CoreAuthService`, `createArgon2idHasher`, `createEventBus`, `createMemoryAdapter`, `defineConfig`, `definePlugin` (+49 more in /api-index.json).

### Verified Runtime Exports from `sea-auth@0.1.0` (extracted from `.d.ts`)

| Symbol | Kind | Signature |
| --- | --- | --- |
| `Argon2idPasswordHasher` | `class` | `class Argon2idPasswordHasher implements PasswordHasher` |
| `base64ToBytes` | `function` | `function base64ToBytes(input: string): Uint8Array` |
| `BruteForceGuard` | `class` | `class BruteForceGuard` |
| `bytesToBase64` | `function` | `function bytesToBase64(bytes: Uint8Array, pad?: boolean): string` |
| `bytesToBase64Url` | `function` | `function bytesToBase64Url(bytes: Uint8Array): string` |
| `constantTimeEqual` | `function` | `function constantTimeEqual(a: string \| Uint8Array, b: string \| Uint8Array): boolean` |
| `CoreAuthService` | `class` | `class CoreAuthService` |
| `createArgon2idHasher` | `function` | `function createArgon2idHasher(params?: Partial<Argon2idParams>): Argon2idPasswordHasher` |
| `createEventBus` | `function` | `function createEventBus(options?: EventBusOptions): SeaAuthEventBus` |
| `createMemoryAdapter` | `function` | `function createMemoryAdapter(): CoreDatabaseAdapter` |
| `defineConfig` | `function` | `function defineConfig<const TPlugins extends readonly AnySeaAuthPlugin[] = readonly AnySeaAuthPlugin[]>(config: SeaAuthConfig<TPlugins>): SeaAuthConfig<TPlugins>` |
| `definePlugin` | `function` | `function definePlugin<const TId extends string, TOptions = undefined, TExtension extends Record<string, unknown> = Record<string, unknown>>(plugin: SeaAuthPlugin<TId, TOptions, TExtension>): SeaAuthPlugin<TId, TOptions,…` |
| `ERROR_CATALOG` | `const` | `const ERROR_CATALOG: Readonly<Record<SeaAuthErrorCode, ErrorDescriptor>>` |
| `extractSessionToken` | `function` | `function extractSessionToken(headers: HeadersInput \| undefined, cookieName: string, allowBearerToken?: boolean): string \| undefined` |
| `generateCsrfToken` | `function` | `function generateCsrfToken(): string` |
| `generateId` | `function` | `function generateId(prefix?: string): string` |
| `generateRandomBytes` | `function` | `function generateRandomBytes(length: number): Uint8Array` |
| `generateSecureToken` | `function` | `function generateSecureToken(byteLength?: number): string` |
| `hashTokenVerifier` | `function` | `function hashTokenVerifier(rawToken: string): string` |
| `isCoreDatabaseAdapter` | `function` | `function isCoreDatabaseAdapter(adapter: DatabaseAdapterContract \| undefined): adapter is CoreDatabaseAdapter` |
| `isSeaAuthError` | `function` | `function isSeaAuthError(value: unknown): value is SeaAuthError` |
| `MAX_DURATION_SECONDS` | `const` | `const MAX_DURATION_SECONDS: number` |
| `MemoryRateLimitStore` | `class` | `class MemoryRateLimitStore implements RateLimitStore` |
| `MIN_SECRET_LENGTH` | `unknown` | `export MIN_SECRET_LENGTH` |
| `normalizeAndValidateEmail` | `function` | `function normalizeAndValidateEmail(rawEmail: string): string` |
| `normalizeName` | `function` | `function normalizeName(rawName: string \| null \| undefined): string \| null` |
| `OWASP_ARGON2ID_DEFAULTS` | `const` | `const OWASP_ARGON2ID_DEFAULTS: Readonly<{ memoryCost: 19456; timeCost: 2; parallelism: 1; hashLength: 32; }>` |
| `OWASP_ARGON2ID_MINIMUMS` | `const` | `const OWASP_ARGON2ID_MINIMUMS: Readonly<{ memoryCost: 12288; timeCost: 2; parallelism: 1; hashLength: 32; }>` |
| `parseCookies` | `function` | `function parseCookies(cookieHeader: string \| null \| undefined): Readonly<Record<string, string>>` |
| `parseDeviceInfo` | `function` | `function parseDeviceInfo(userAgent: string \| null \| undefined): DeviceInfo \| null` |
| `parseDurationToSeconds` | `function` | `function parseDurationToSeconds(input: DurationInput, bounds: ParseDurationBounds): number` |
| `parseSemver` | `function` | `function parseSemver(version: string): ParsedSemver \| null` |
| … | … | 29 more exports in https://sea-auth.pages.dev/api-index.json |
