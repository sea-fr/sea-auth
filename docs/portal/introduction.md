---
title: "Introduction"
slug: "introduction"
category: "Getting Started"
version: "0.1.0"
canonical_url: "https://sea-auth.pages.dev/docs/introduction"
markdown_url: "https://sea-auth.pages.dev/docs/introduction.md"
topic_bundle: "https://sea-auth.pages.dev/llms-core.txt"
api_index: "https://sea-auth.pages.dev/api-index.json"
package: "sea-auth"
estimated_tokens: 1785
---
# Introduction

> Learn what Sea Auth is, its architectural philosophy, and how it keeps your authentication lightweight, type-safe, and database agnostic.

- **Canonical URL**: https://sea-auth.pages.dev/docs/introduction
- **Markdown URL**: https://sea-auth.pages.dev/docs/introduction.md
- **Topic Bundle**: https://sea-auth.pages.dev/llms-core.txt
- **Category**: Getting Started
- **Package**: `sea-auth`
- **Package Contract**: https://sea-auth.pages.dev/packages/sea-auth.md

## What is Sea Auth?

Sea Auth is a lightweight, modular, TypeScript-first authentication framework designed for modern Node.js (>= 20), Bun, and Web Standard runtimes. It separates authentication logic into a focused Core Engine surrounded by interchangeable database adapters, ORM bridges, optional plugins, and thin framework integrations.

- Minimal Core footprint: packages/core depends only on @noble/hashes for audited Argon2id password hashing.
- Server-side sessions by default: 256-bit CSPRNG opaque tokens stored exclusively as SHA-256 verifiers in your database, Redis, or Upstash REST.
- Database, ORM & Edge freedom: bring native drivers (PostgreSQL, MySQL, SQLite, MongoDB, Redis), serverless/Edge adapters (Cloudflare D1, Turso libSQL, Upstash REST), Drizzle ORM, or Prisma ORM.
- Framework agnostic: official thin adapters for Seakit, Hono, Express, Fastify, Elysia, Next.js, Nuxt, SvelteKit, ForgeJS, and Zee plus React, Svelte, and Vue UI bindings.

## Current Workspace Version (v0.1.0)

The workspace implements all 45 TypeScript packages across core, database, ORM, framework, plugin, enterprise SSO/provisioning, and frontend layers—including 6 ready-to-clone starter templates, Live-DB CI validation (PostgreSQL 16, MySQL 8.4, MongoDB 7, Redis 7), 25 Web Standard Edge-compatible packages, serverless adapters (D1, Turso/libSQL, Upstash), reactive React/Svelte/Vue bindings, WCAG AA UI component kits, Scoped API Keys, Asymmetric EdDSA/ES256 JWT + JWKS, Hash-Chained Security Audit Logs, Enterprise SAML 2.0, SCIM 2.0 Directory Provisioning, and Admin Impersonation.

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
