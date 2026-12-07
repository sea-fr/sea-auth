---
title: "Security Architecture & Best Practices"
slug: "security-guide"
category: "Security Guide"
version: "0.1.0"
canonical_url: "https://sea-auth.pages.dev/docs/security-guide"
markdown_url: "https://sea-auth.pages.dev/docs/security-guide.md"
topic_bundle: "https://sea-auth.pages.dev/llms-security.txt"
api_index: "https://sea-auth.pages.dev/api-index.json"
package: "sea-auth"
estimated_tokens: 1967
---
# Security Architecture & Best Practices

> Accurate technical overview of Sea Auth’s implemented security controls: Argon2id, hashed server-side sessions, CSRF/Origin checks, rate limiting, and production deployment.

- **Canonical URL**: https://sea-auth.pages.dev/docs/security-guide
- **Markdown URL**: https://sea-auth.pages.dev/docs/security-guide.md
- **Topic Bundle**: https://sea-auth.pages.dev/llms-security.txt
- **Category**: Security Guide
- **Package**: `sea-auth`
- **Package Contract**: https://sea-auth.pages.dev/packages/sea-auth.md

## Implemented Security Controls

| Control | Implemented Mechanism |
| --- | --- |
| Password Hashing | Argon2id via @noble/hashes with per-password random salt, PHC string format, and automatic rehash on parameter upgrades. |
| Session Storage | 256-bit CSPRNG opaque tokens stored exclusively as SHA-256 verifiers; sliding + absolute expiration and atomic rotation. |
| CSRF Defense | Origin & Sec-Fetch-Site validation against trustedOrigins; Origin: null is blocked on mutating routes; HttpOnly + SameSite cookies. |
| Open Redirect Guard | validateRedirectUrl() allows relative paths or origins listed explicitly in trustedOrigins; blocks protocol-relative // and javascript: URLs. |
| Brute-Force & Rate Limiting | Sliding rate-limit windows + (email, ip) brute-force cooldown; supports distributed Redis via @sea-auth/redis. |
| Anti-Enumeration | Forgot password, email verification request, and magic link endpoints return uniform accepted responses. |
| OAuth & MFA | Mandatory PKCE S256, Web Crypto JWKS verification, AES-256-GCM encrypted TOTP secrets, and WebAuthn signCount clone detection. |
| Scoped API Keys & JWTs | SHA-256 hashed API keys with RBAC least-privilege checks; EdDSA/ES256 JWTs rejecting alg: "none", HMAC confusion, embedded jwk/jku headers, and SSRF JWKS URLs. |
| Audit Logs & Webhooks | Tamper-evident SHA-256 hash-chained SeaAuthEventBus audit records with recursive secret redaction and SSRF-safe HMAC-SHA256 webhook signatures. |
| Enterprise SAML, SCIM & Admin | SAML 2.0 Exclusive C14N + XSW1–XSW8/XXE defenses, cross-tenant isolated SCIM 2.0 RFC 7644 filter guards, rank-ceiling admin locks, and time-bounded non-extendable impersonation. |

## Production Deployment Checklist

- Store SEA_AUTH_SECRET (>= 32 bytes random) exclusively in server-side environment variables or a secret manager; never prefix with VITE_ or NEXT_PUBLIC_.
- Set APP_URL and trustedOrigins to exact https:// production origins.
- Enable trustProxy on @sea-auth/http only when deployed behind a trusted reverse proxy that strips client-supplied X-Forwarded-For headers.
- Run `npx sea-auth doctor` in CI/CD before deployment to catch weak secrets, missing HTTPS, or leaked browser env prefixes.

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
