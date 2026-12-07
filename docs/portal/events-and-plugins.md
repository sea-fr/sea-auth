---
title: "Events, Hooks & Custom Plugins"
slug: "events-and-plugins"
category: "Core Concepts"
version: "0.1.0"
canonical_url: "https://sea-auth.pages.dev/docs/events-and-plugins"
markdown_url: "https://sea-auth.pages.dev/docs/events-and-plugins.md"
topic_bundle: "https://sea-auth.pages.dev/llms-core.txt"
api_index: "https://sea-auth.pages.dev/api-index.json"
package: "sea-auth"
estimated_tokens: 1902
---
# Events, Hooks & Custom Plugins

> Subscribe to typed authentication events and build custom server plugins using definePlugin() and auth.getExtension().

- **Canonical URL**: https://sea-auth.pages.dev/docs/events-and-plugins
- **Markdown URL**: https://sea-auth.pages.dev/docs/events-and-plugins.md
- **Topic Bundle**: https://sea-auth.pages.dev/llms-core.txt
- **Category**: Core Concepts
- **Package**: `sea-auth`
- **Package Contract**: https://sea-auth.pages.dev/packages/sea-auth.md

## Typed Event Bus with Error Isolation

Sea Auth emits strongly typed lifecycle events (user:created, session:created, session:revoked, password:changed, etc.). Subscriber exceptions are isolated so a failing analytics or audit hook cannot interrupt authentication responses.

```ts
// File: src/audit-events.ts
const unsubscribe = auth.events.on('session:created', ({ userId, sessionId }) => {
  console.info('Session issued', { userId, sessionId });
});

// Clean up subscription when needed
unsubscribe();
```

## Writing a Custom Server Plugin (definePlugin)

Use definePlugin() to register custom HTTP endpoints under basePath, lifecycle hooks (init/destroy), and a typed programmatic extension accessible via auth.getExtension<T>(id):

```ts
// File: src/plugins/audit-log-plugin.ts
import { definePlugin } from 'sea-auth';

export interface AuditExtension {
  readonly getRecentCount: () => number;
}

export function auditLogPlugin() {
  let count = 0;

  return definePlugin<'audit-log', Record<string, never>, AuditExtension>({
    id: 'audit-log',
    version: '0.1.0',
    coreVersion: '^0.1.0',
    init(ctx) {
      ctx.events.on('session:created', () => {
        count += 1;
      });
    },
    extend() {
      return {
        getRecentCount: () => count,
      };
    },
    routes: [
      {
        method: 'GET',
        path: '/audit/stats',
        requireAuth: true,
        handler: async () =>
          Response.json({ recentLogins: count }),
      },
    ],
  });
}

// Retrieve typed extension anywhere on the server:
// const audit = auth.getExtension<AuditExtension>('audit-log');
```

## DAG Plugin Validation Guarantees

- Kahn topological ordering guarantees dependency plugins (such as oauth) initialize before dependent providers (google, github).
- Circular dependency chains, duplicate plugin IDs, incompatible core semver ranges, and conflicting HTTP route paths fail fast at startup.
- Each plugin exposes typed APIs via auth.getExtension<T>(pluginId) without mutating global state.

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
