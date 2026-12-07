---
title: "Basic Configuration & Email Hooks"
slug: "configuration"
category: "Getting Started"
version: "0.1.0"
canonical_url: "https://sea-auth.pages.dev/docs/configuration"
markdown_url: "https://sea-auth.pages.dev/docs/configuration.md"
topic_bundle: "https://sea-auth.pages.dev/llms-core.txt"
api_index: "https://sea-auth.pages.dev/api-index.json"
package: "sea-auth"
estimated_tokens: 2550
---
# Basic Configuration & Email Hooks

> Complete reference for SeaAuthConfig: environment variables, email delivery hooks, cookie security, sliding sessions, Argon2id tuning, rate limiting, and redactConfig().

- **Canonical URL**: https://sea-auth.pages.dev/docs/configuration
- **Markdown URL**: https://sea-auth.pages.dev/docs/configuration.md
- **Topic Bundle**: https://sea-auth.pages.dev/llms-core.txt
- **Category**: Getting Started
- **Package**: `sea-auth`
- **Package Contract**: https://sea-auth.pages.dev/packages/sea-auth.md

## Core Configuration Reference (SeaAuthConfig)

| Option | Type | Default / Requirement |
| --- | --- | --- |
| secret | string | Required in production. Minimum 32 characters with >= 8 unique characters. |
| basePath | string | '/api/auth' (normalized; path traversal blocked). |
| trustedOrigins | readonly string[] | Explicit http(s) origins (no wildcards "*") for CSRF/Origin & redirect checks. |
| database | CoreDatabaseAdapter | Native driver (@sea-auth/postgres, etc.), drizzleAdapter(), or prismaAdapter(). |
| emailAndPassword.minPasswordLength | number | 10 characters (max 128; supports uppercase/number/symbol rules & customPasswordValidator). |
| emailAndPassword.requireEmailVerification | boolean | false (set true to require verified email before sign-in). |
| session.expiresIn | DurationInput | '7d' sliding idle session window. |
| session.updateAge | DurationInput | '1d' minimum interval before refreshing sliding session expiry. |
| session.absoluteMaxAge | DurationInput | '30d' hard maximum session lifetime. |
| session.maxConcurrentSessions | number | 10 active devices per user (0 = unlimited). |
| session.allowBearerToken | boolean | false (set true to also accept Authorization: Bearer <token> for mobile/CLI apps). |
| cookie.name / useHostPrefix | string / boolean | 'sea_auth_session' (set useHostPrefix: true in HTTPS production for '__Host-sea_auth_session'). |
| tokens.emailVerificationExpiresIn | DurationInput | '24h' single-use hashed email verification token TTL. |
| tokens.passwordResetExpiresIn | DurationInput | '15m' single-use hashed password reset token TTL. |
| rateLimit.window / maxRequests | DurationInput / number | '1m' window / 60 requests + exponential brute-force lockout (5 failed attempts). |
| plugins | readonly AnySeaAuthPlugin[] | [] — resolved and initialized in Kahn DAG dependency order. |

## Email Delivery Hooks (Verification & Password Reset)

Sea Auth never locks you into a single email vendor. Configure email.sendVerificationEmail and email.sendPasswordResetEmail in SeaAuthConfig to deliver single-use tokens via Resend, Postmark, SES, or Nodemailer:

```ts
// File: src/auth.ts (Complete Production Configuration)
import { SeaAuth } from 'sea-auth';
import { createPostgresAdapter } from '@sea-auth/postgres';
import { createRedisRateLimitStore } from '@sea-auth/redis';

export const auth = SeaAuth({
  appName: 'Acme Cloud',
  secret: process.env.SEA_AUTH_SECRET!,
  basePath: '/api/auth',
  trustedOrigins: ['https://app.acme.dev'],
  database: createPostgresAdapter({ pool }),
  cookie: {
    name: 'sea_auth_session',
    sameSite: 'lax',
    secure: true,
    useHostPrefix: true, // Emits __Host-sea_auth_session over HTTPS
  },
  session: {
    expiresIn: '7d',
    updateAge: '1d',
    absoluteMaxAge: '30d',
    maxConcurrentSessions: 10,
    allowBearerToken: false, // Set true if serving native iOS/Android/CLI clients
  },
  email: {
    sendVerificationEmail: async ({ user, token, expiresAt }) => {
      const verifyUrl = `https://app.acme.dev/verify-email?token=${encodeURIComponent(token)}`;
      await mailer.send({
        to: user.email,
        subject: 'Verify your Acme Cloud email',
        text: `Verify your email before ${expiresAt.toISOString()}: ${verifyUrl}`,
      });
    },
    sendPasswordResetEmail: async ({ user, token, expiresAt }) => {
      const resetUrl = `https://app.acme.dev/reset-password?token=${encodeURIComponent(token)}`;
      await mailer.send({
        to: user.email,
        subject: 'Reset your Acme Cloud password',
        text: `Reset link (valid until ${expiresAt.toISOString()}): ${resetUrl}`,
      });
    },
  },
  rateLimit: {
    window: '1m',
    maxRequests: 60,
    store: createRedisRateLimitStore({ redis: redisClient }),
    lockout: {
      maxFailedAttempts: 5,
      baseLockoutSeconds: 60,
      maxLockoutSeconds: 900,
    },
  },
});
```

## Environment Variables & Safe Redaction

```ts
// File: .env.example & redactConfig()
// Recommended .env variables (generate secret via: openssl rand -base64 32)
// SEA_AUTH_SECRET=replace-with-at-least-32-chars-of-high-entropy
// APP_URL=https://app.acme.dev
// DATABASE_URL=postgresql://user:pass@localhost:5432/app

import { redactConfig } from 'sea-auth';
import { auth } from './auth';

// Safe to log in startup diagnostics — secret is replaced with { configured: true, value: '[REDACTED]' }
console.log(redactConfig(auth.config));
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
