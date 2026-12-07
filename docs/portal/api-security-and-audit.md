---
title: "API Keys, JWT / JWKS & Audit Logs"
slug: "api-security-and-audit"
category: "Plugins"
version: "0.1.0"
canonical_url: "https://sea-auth.pages.dev/docs/api-security-and-audit"
markdown_url: "https://sea-auth.pages.dev/docs/api-security-and-audit.md"
topic_bundle: "https://sea-auth.pages.dev/llms-plugins.txt"
api_index: "https://sea-auth.pages.dev/api-index.json"
package: "@sea-auth/api-keys"
estimated_tokens: 1864
---
# API Keys, JWT / JWKS & Audit Logs

> Production-hardened machine-to-machine API keys (@sea-auth/api-keys), stateless EdDSA/ES256 JWTs with automatic JWKS rotation (@sea-auth/jwt), and tamper-evident hash-chained security audit logs (@sea-auth/audit).

- **Canonical URL**: https://sea-auth.pages.dev/docs/api-security-and-audit
- **Markdown URL**: https://sea-auth.pages.dev/docs/api-security-and-audit.md
- **Topic Bundle**: https://sea-auth.pages.dev/llms-plugins.txt
- **Category**: Plugins
- **Package**: `@sea-auth/api-keys`
- **Package Contract**: https://sea-auth.pages.dev/packages/api-keys.md

## 1. Scoped API Keys & Service Tokens (@sea-auth/api-keys)

apiKeysPlugin issues personal access tokens and service-account credentials with identifiable prefixes (e.g. sa_live_... or sa_svc_...). Plaintext tokens are returned once upon creation and persisted exclusively as SHA-256 digests (keyHash) alongside organization boundaries, per-key sliding-window rate limits, and optional live least-privilege checks via @sea-auth/rbac.

```ts
// File: src/auth-api-security.ts
import { SeaAuth } from 'sea-auth';
import { rbacPlugin } from '@sea-auth/rbac';
import { apiKeysPlugin, type ApiKeysExtension } from '@sea-auth/api-keys';
import { jwtPlugin, type JwtExtension } from '@sea-auth/jwt';
import { auditPlugin, type AuditExtension } from '@sea-auth/audit';

export const auth = SeaAuth({
  secret: process.env.SEA_AUTH_SECRET!,
  database: myAdapter,
  trustedOrigins: ['https://app.example.com'],
  plugins: [
    rbacPlugin(),
    apiKeysPlugin({
      prefix: 'sa_live_',
      defaultRateLimitPerMinute: 120,
      enforceRbac: true,
    }),
    jwtPlugin({
      algorithm: 'EdDSA', // Web Crypto Ed25519 (or 'ES256' P-256)
      issuer: 'https://auth.example.com',
      audience: 'api.example.com',
      accessTokenTtlSeconds: 900,
    }),
    auditPlugin({
      excludeEvents: ['session:refreshed'],
    }),
  ],
});

await auth.init();

// Issue a scoped Personal Access Token for a user in an organization:
const apiKeys = auth.getExtension<ApiKeysExtension>('api-keys')!;
const issuedKey = await apiKeys.createKey({
  name: 'CI Deploy Token',
  ownerId: 'usr_123',
  organizationId: 'org_acme',
  scopes: ['project:read', 'deploy:write'],
  expiresInSeconds: 60 * 60 * 24 * 30,
});
```

| Method & Route (under basePath) | Access | Purpose |
| --- | --- | --- |
| GET /api-keys · POST /api-keys | Authenticated session | List or issue SHA-256 hashed personal API keys with prefix & scopes. |
| POST /api-keys/revoke · POST /api-keys/rotate | Owner-verified session | Revoke a key or atomically rotate into a new secret with remaining TTL. |
| POST /api-keys/verify | API gateway / bearer | Verify key hash, expiration, revocation, org scope, RBAC permission, and per-key rate limit. |

## 2. Stateless EdDSA/ES256 JWTs & JWKS Auto-Rotation (@sea-auth/jwt)

jwtPlugin issues short-lived compact JWT access tokens signed via Web Crypto EdDSA (Ed25519) or ES256 (P-256) without calling external binaries. Signing keys rotate automatically while keeping previous public keys in /.well-known/jwks.json during the grace window so downstream microservices verify tokens without downtime.

```ts
// File: src/microservice-jwt-verifier.ts
import { createRemoteJwksVerifier } from '@sea-auth/jwt';

// Standalone Web Standard verifier safe for Cloudflare Workers, Hono, Next.js Edge, or Node:
export const verifyAccessToken = createRemoteJwksVerifier({
  jwksUri: 'https://auth.example.com/api/auth/.well-known/jwks.json',
  expectedIssuer: 'https://auth.example.com',
  expectedAudience: 'api.example.com',
  allowedAlgorithms: ['EdDSA', 'ES256'],
  cacheTtlSeconds: 300,
});

// Rejects alg: "none", HMAC key confusion, embedded jwk/jku/x5u headers, and private SSRF URLs:
const claims = await verifyAccessToken(bearerToken);
console.log(claims.sub, claims.org_id, claims.scope);
```

## 3. Tamper-Evident Audit Trail, Webhooks & OpenTelemetry (@sea-auth/audit)

auditPlugin subscribes to SeaAuthEventBus events (sign-ins, failures, password/MFA changes, session revocations, API key mutations, and JWT key rotations), recursively redacts sensitive fields (password, token, secret, apiKey, cookie), and links sequential entries in a SHA-256 cryptographic hash chain verifiable via verifyAuditChain().

```ts
// File: src/audit-sinks.ts
import {
  auditPlugin,
  createSqlAuditStore,
  createWebhookAuditSink,
  verifyAuditChain,
  type AuditExtension,
} from '@sea-auth/audit';

export const audit = auditPlugin({
  // Parameterized SQL persistence (PostgreSQL, MySQL, SQLite)
  store: createSqlAuditStore(sqlExecutor, 'postgres'),
  // Optional SSRF-safe HMAC-SHA256 webhook sink (X-Sea-Auth-Signature header)
  sinks: [
    createWebhookAuditSink({
      url: 'https://siem.example.com/webhooks/sea-auth',
      signingSecret: process.env.AUDIT_WEBHOOK_SECRET!,
      minSeverity: 'warn',
    }),
  ],
  // OpenTelemetry span instrumentation
  tracer: otelTracer,
});

// Verify tamper-evident hash chain integrity at any time:
// const auditExt = auth.getExtension<AuditExtension>('audit')!;
// const check = await auditExt.verifyIntegrity();
```

## Verified Exports & Anti-Hallucination Guardrails

- ONLY import symbols that appear in the Verified Exports list or in https://sea-auth.pages.dev/api-index.json.
- NEVER use subpath imports such as "sea-auth/client", "sea-auth/react", or "sea-auth/adapters/*"; every Sea Auth package exports exclusively from its package root (".").
- NEVER mix Better Auth (`betterAuth()`, `auth.api.getSession`), NextAuth (`NextAuth()`), or Lucia (`new Lucia()`) APIs into Sea Auth code.
- For this topic, install and import directly from `@sea-auth/api-keys` (v0.1.0).
- Verified symbols for this page: `apiKeysPlugin`, `assertValidPrefix`, `createMemoryApiKeyStore`, `extractApiKeyFromHeaders`, `hasAllApiKeyScopes`, `matchesApiKeyScope`, `normalizeScopes`, `toPublicApiKey`.

### Verified Runtime Exports from `@sea-auth/api-keys@0.1.0` (extracted from `.d.ts`)

| Symbol | Kind | Signature |
| --- | --- | --- |
| `apiKeysPlugin` | `function` | `function apiKeysPlugin(options?: ApiKeysPluginOptions): SeaAuthPlugin<'api-keys', ApiKeysPluginOptions, ApiKeysExtension>` |
| `assertValidPrefix` | `function` | `function assertValidPrefix(prefix: string): string` |
| `createMemoryApiKeyStore` | `function` | `function createMemoryApiKeyStore(): ApiKeyStore` |
| `extractApiKeyFromHeaders` | `function` | `function extractApiKeyFromHeaders(input: Request \| Headers, headerNames?: readonly string[]): string \| null` |
| `hasAllApiKeyScopes` | `function` | `function hasAllApiKeyScopes(grantedScopes: readonly string[], requiredPermissions: readonly string[]): boolean` |
| `matchesApiKeyScope` | `function` | `function matchesApiKeyScope(grantedScope: string, requiredPermission: string): boolean` |
| `normalizeScopes` | `function` | `function normalizeScopes(scopes: readonly string[] \| undefined): readonly string[]` |
| `toPublicApiKey` | `function` | `function toPublicApiKey(record: ApiKeyRecord): PublicApiKeyRecord` |
