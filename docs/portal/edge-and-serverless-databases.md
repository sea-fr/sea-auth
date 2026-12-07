---
title: "Edge & Serverless Databases (D1, Turso, Upstash)"
slug: "edge-and-serverless-databases"
category: "Database"
version: "0.1.0"
canonical_url: "https://sea-auth.pages.dev/docs/edge-and-serverless-databases"
markdown_url: "https://sea-auth.pages.dev/docs/edge-and-serverless-databases.md"
topic_bundle: "https://sea-auth.pages.dev/llms-db.txt"
api_index: "https://sea-auth.pages.dev/api-index.json"
package: "@sea-auth/d1"
estimated_tokens: 1374
---
# Edge & Serverless Databases (D1, Turso, Upstash)

> Deploy Sea Auth across Cloudflare Workers, Vercel Edge, Deno, and Bun using 25 Web Standard Edge packages alongside Cloudflare D1, Turso/libSQL, and HTTP-based Upstash Redis REST.

- **Canonical URL**: https://sea-auth.pages.dev/docs/edge-and-serverless-databases
- **Markdown URL**: https://sea-auth.pages.dev/docs/edge-and-serverless-databases.md
- **Topic Bundle**: https://sea-auth.pages.dev/llms-db.txt
- **Category**: Database
- **Package**: `@sea-auth/d1`
- **Package Contract**: https://sea-auth.pages.dev/packages/d1.md

## 1. Web Standard Edge Runtime Compatibility

All 25 Edge-targeted packages (sea-auth, @sea-auth/adapters, @sea-auth/http, @sea-auth/hono, @sea-auth/seakit, @sea-auth/oauth + provider plugins, @sea-auth/magic-link, @sea-auth/otp, @sea-auth/two-factor, @sea-auth/passkey, @sea-auth/api-keys, @sea-auth/jwt, @sea-auth/audit, @sea-auth/saml, @sea-auth/scim, @sea-auth/admin, @sea-auth/rbac, @sea-auth/client, and the 3 serverless adapters) use pure Web Crypto and Web Standard Fetch APIs with zero node:* built-in imports, zero Node Buffer globals, and zero process lookups.

| Adapter Package | Target Platform | Transport & Atomic Guarantees |
| --- | --- | --- |
| @sea-auth/d1 | Cloudflare Workers / Cloudflare Pages D1 | Native D1Database prepared statements (.prepare().bind()), .batch() atomic execution, SqlMigrationRunner DDL |
| @sea-auth/libsql | Turso / libSQL (HTTP, WebSocket, Embedded Replicas) | Works with @libsql/client and @libsql/client/web, interactive transaction("write"), PRAGMA foreign_keys, replica .sync() |
| @sea-auth/upstash | Upstash Redis REST (Workers / Vercel Edge / Deno) | Pure Web Standard fetch() REST client + .pipeline() with zero TCP sockets, session repository, and distributed RateLimitStore |

## 2. Cloudflare D1 Adapter (@sea-auth/d1)

```ts
// File: src/worker.ts (Hono + Cloudflare D1 + Upstash Rate Limiter)
import { Hono } from 'hono';
import { SeaAuth } from 'sea-auth';
import { createD1Adapter } from '@sea-auth/d1';
import { createHonoAuthHandler, createHonoAuthMiddleware, requireHonoAuth } from '@sea-auth/hono';
import { createUpstashRedisClient, createUpstashRateLimitStore } from '@sea-auth/upstash';

type Env = {
  DB: D1Database;
  SEA_AUTH_SECRET: string;
  UPSTASH_REDIS_REST_URL: string;
  UPSTASH_REDIS_REST_TOKEN: string;
};

const app = new Hono<{ Bindings: Env }>();

function buildAuth(env: Env) {
  const upstash = createUpstashRedisClient({
    url: env.UPSTASH_REDIS_REST_URL,
    token: env.UPSTASH_REDIS_REST_TOKEN,
  });

  return SeaAuth({
    secret: env.SEA_AUTH_SECRET,
    trustedOrigins: ['https://app.example.com'],
    database: createD1Adapter(env.DB, { autoMigrate: true }),
    rateLimit: {
      store: createUpstashRateLimitStore(upstash),
    },
  });
}

app.use('*', async (c, next) => createHonoAuthMiddleware(buildAuth(c.env))(c, next));
app.all('/api/auth/*', (c) => createHonoAuthHandler(buildAuth(c.env))(c));
app.get('/api/me', requireHonoAuth(), (c) => c.json({ user: c.get('seaAuthUser') }));

export default app;
```

## 3. Turso / libSQL & Hybrid Upstash Sessions

```ts
// File: src/edge-db.ts (@sea-auth/libsql + @sea-auth/upstash)
import { createClient } from '@libsql/client/web';
import { createLibSqlAdapter } from '@sea-auth/libsql';
import {
  createUpstashRedisClient,
  createHybridUpstashAdapter,
} from '@sea-auth/upstash';

// 1. Connect to remote Turso database over HTTPS Web Standard transport
const libsqlClient = createClient({
  url: process.env.TURSO_DATABASE_URL!,
  authToken: process.env.TURSO_AUTH_TOKEN!,
});
const primaryDb = createLibSqlAdapter(libsqlClient, {
  enableForeignKeys: true,
  autoMigrate: true,
});

// 2. Accelerate global Edge session reads with Upstash Redis REST
const upstashRedis = createUpstashRedisClient({
  url: process.env.UPSTASH_REDIS_REST_URL!,
  token: process.env.UPSTASH_REDIS_REST_TOKEN!,
});

export const edgeDatabase = createHybridUpstashAdapter(primaryDb, upstashRedis, {
  keyPrefix: 'sea_auth:',
});
```

> **Edge Runtime Verification Guarantee**: tests/edge-compatibility.test.ts continuously bundles all 25 Edge packages via esbuild platform: "neutral" and runs end-to-end SeaAuth + Hono + D1 + Upstash + OAuth PKCE S256 smoke tests inside a strict vm sandbox stripped of Buffer, process, and require.

## Verified Exports & Anti-Hallucination Guardrails

- ONLY import symbols that appear in the Verified Exports list or in https://sea-auth.pages.dev/api-index.json.
- NEVER use subpath imports such as "sea-auth/client", "sea-auth/react", or "sea-auth/adapters/*"; every Sea Auth package exports exclusively from its package root (".").
- NEVER mix Better Auth (`betterAuth()`, `auth.api.getSession`), NextAuth (`NextAuth()`), or Lucia (`new Lucia()`) APIs into Sea Auth code.
- For this topic, install and import directly from `@sea-auth/d1` (v0.1.0).
- Verified symbols for this page: `createD1Adapter`.

### Verified Runtime Exports from `@sea-auth/d1@0.1.0` (extracted from `.d.ts`)

| Symbol | Kind | Signature |
| --- | --- | --- |
| `createD1Adapter` | `function` | `function createD1Adapter(db: D1DatabaseLike, options?: D1AdapterOptions): D1DatabaseAdapter` |
