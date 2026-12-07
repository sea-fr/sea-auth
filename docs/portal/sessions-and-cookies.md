---
title: "Sessions, Devices & Cookies"
slug: "sessions-and-cookies"
category: "Session Management"
version: "0.1.0"
canonical_url: "https://sea-auth.pages.dev/docs/sessions-and-cookies"
markdown_url: "https://sea-auth.pages.dev/docs/sessions-and-cookies.md"
topic_bundle: "https://sea-auth.pages.dev/llms-core.txt"
api_index: "https://sea-auth.pages.dev/api-index.json"
package: "sea-auth"
estimated_tokens: 1746
---
# Sessions, Devices & Cookies

> Server-side hashed session creation, validation, sliding/absolute expiration, token rotation, multi-device revocation, and cookie hardening.

- **Canonical URL**: https://sea-auth.pages.dev/docs/sessions-and-cookies
- **Markdown URL**: https://sea-auth.pages.dev/docs/sessions-and-cookies.md
- **Topic Bundle**: https://sea-auth.pages.dev/llms-core.txt
- **Category**: Session Management
- **Package**: `sea-auth`
- **Package Contract**: https://sea-auth.pages.dev/packages/sea-auth.md

## How Server-Side Sessions Work

Sea Auth issues 256-bit cryptographically random session tokens and persists only their SHA-256 hash verifier in your database or Redis store. If a read-only database backup is exposed, attackers still cannot forge valid session cookies.

- Sliding + absolute expiration: sessions extend cleanly within expiresIn while never exceeding absoluteExpiresIn.
- Session rotation: refreshSession({ rotateToken: true }) atomically replaces the token verifier and emits a fresh Set-Cookie header.
- Device metadata: user-agent strings are parsed into structured device summaries stored per session.

## Multi-Device Inspection & Revocation

```ts
// File: src/sessions.ts
// List all active sessions owned by the current user
const sessions = await auth.listSessions({ headers: request.headers });

// Revoke a specific device session (ownership enforced automatically)
await auth.revokeSession({
  headers: request.headers,
  sessionId: targetSessionId,
});

// Sign out all other devices while keeping the current session active
await auth.revokeAllSessions({
  headers: request.headers,
  exceptCurrent: true,
});
```

## Secure Cookie Defaults

Session cookies default to HttpOnly, SameSite=Lax (configurable), Path=/, and Secure=true in production (HTTPS). All HTTP auth responses include Cache-Control: no-store, X-Content-Type-Options: nosniff, and Vary: Cookie, Origin.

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
