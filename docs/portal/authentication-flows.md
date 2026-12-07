---
title: "Core Authentication Flows"
slug: "authentication-flows"
category: "Authentication"
version: "0.1.0"
canonical_url: "https://sea-auth.pages.dev/docs/authentication-flows"
markdown_url: "https://sea-auth.pages.dev/docs/authentication-flows.md"
topic_bundle: "https://sea-auth.pages.dev/llms-core.txt"
api_index: "https://sea-auth.pages.dev/api-index.json"
package: "sea-auth"
estimated_tokens: 1869
---
# Core Authentication Flows

> Complete guide to verified Core methods: signUp, signIn, signOut, getUser, getSession, password reset, email verification, and account management.

- **Canonical URL**: https://sea-auth.pages.dev/docs/authentication-flows
- **Markdown URL**: https://sea-auth.pages.dev/docs/authentication-flows.md
- **Topic Bundle**: https://sea-auth.pages.dev/llms-core.txt
- **Category**: Authentication
- **Package**: `sea-auth`
- **Package Contract**: https://sea-auth.pages.dev/packages/sea-auth.md

## Sign Up, Sign In & Sign Out

```ts
// File: src/auth-actions.ts
// 1. Sign Up — hashes password with Argon2id and creates a session
const created = await auth.signUp({
  email: 'grace@example.com',
  password: 'CorrectHorseBatteryStaple!2026',
  name: 'Grace Hopper',
});

// 2. Sign In — constant-time verification + transparent Argon2id rehash on upgrade
const signedIn = await auth.signIn({
  email: 'grace@example.com',
  password: 'CorrectHorseBatteryStaple!2026',
});

// 3. Sign Out — revokes server-side session and returns Clear-Cookie header
const signedOut = await auth.signOut({ token: signedIn.token });
```

## Password Management & Email Verification

```ts
// File: src/credentials.ts
// Change password while authenticated (rotates active session & can revoke others)
await auth.changePassword({
  token: signedIn.token,
  currentPassword: 'CorrectHorseBatteryStaple!2026',
  newPassword: 'UpdatedLongPassphrase#2026',
  revokeOtherSessions: true,
});

// Forgot password (anti-enumeration: always returns { accepted: true })
await auth.requestPasswordReset({ email: 'grace@example.com' });

// Consume single-use hashed password reset token
await auth.resetPassword({
  token: resetTokenFromEmail,
  newPassword: 'RecoveredPassphrase#2026',
});

// Request & verify email token
await auth.requestEmailVerification({ token: signedIn.token });
await auth.verifyEmail({ token: emailVerificationToken });
```

## User Lookup & Account Management

```ts
// File: src/account.ts
const user = await auth.getUser({ userId: created.user.id });

const updated = await auth.updateAccount({
  token: signedIn.token,
  name: 'Rear Admiral Grace Hopper',
  metadata: { timezone: 'UTC' },
});

// Account deletion requires re-verifying the current password
await auth.deleteAccount({
  token: signedIn.token,
  currentPassword: 'UpdatedLongPassphrase#2026',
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
