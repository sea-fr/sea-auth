---
title: "Hono & Elysia"
slug: "hono-and-elysia"
category: "Framework Integrations"
version: "0.1.0"
canonical_url: "https://sea-auth.pages.dev/docs/hono-and-elysia"
markdown_url: "https://sea-auth.pages.dev/docs/hono-and-elysia.md"
topic_bundle: "https://sea-auth.pages.dev/llms-frameworks.txt"
api_index: "https://sea-auth.pages.dev/api-index.json"
package: "@sea-auth/hono"
estimated_tokens: 992
---
# Hono & Elysia

> Web Standard session middleware, context derivation, and open-redirect-safe route guards for Hono and Elysia.

- **Canonical URL**: https://sea-auth.pages.dev/docs/hono-and-elysia
- **Markdown URL**: https://sea-auth.pages.dev/docs/hono-and-elysia.md
- **Topic Bundle**: https://sea-auth.pages.dev/llms-frameworks.txt
- **Category**: Framework Integrations
- **Package**: `@sea-auth/hono`
- **Package Contract**: https://sea-auth.pages.dev/packages/hono.md

## Hono Middleware, Context Variables & Route Guards

createHonoAuthMiddleware(auth) resolves the active session on every request, sets c.get("seaAuthUser"), c.get("seaAuthSession"), and c.get("seaAuth"), and appends sliding-session Set-Cookie headers onto the outgoing Response.

```ts
// File: src/hono-app.ts
import { Hono } from 'hono';
import {
  createHonoAuthHandler,
  createHonoAuthMiddleware,
  requireHonoAuth,
  type SeaAuthHonoVariables,
} from '@sea-auth/hono';
import { auth } from './auth';

const app = new Hono<{ Variables: SeaAuthHonoVariables }>();

// 1. Global session resolution middleware
app.use('*', createHonoAuthMiddleware(auth, { trustProxy: true }));

// 2. Mount all /api/auth/* endpoints
app.all('/api/auth/*', createHonoAuthHandler(auth));

// 3. Protect API or SSR routes with requireHonoAuth({ redirectTo? })
app.get('/api/me', requireHonoAuth(), (c) => {
  return c.json({
    user: c.get('seaAuthUser'),
    session: c.get('seaAuthSession'),
  });
});

app.get('/dashboard', requireHonoAuth({ redirectTo: '/login' }), (c) => {
  return c.text(`Welcome ${c.get('seaAuthUser')?.email}`);
});
```

## Elysia Plugin, Context Derivation & beforeHandle Guard

createElysiaAuthPlugin(auth) mounts /api/auth/* and registers createElysiaAuthDerive(auth) so every route receives { seaAuth, seaAuthUser, seaAuthSession } in its context.

```ts
// File: src/elysia-app.ts
import { Elysia } from 'elysia';
import {
  createElysiaAuthPlugin,
  createElysiaAuthDerive,
  requireElysiaAuth,
} from '@sea-auth/elysia';
import { auth } from './auth';

const app = new Elysia()
  // Option A: Full plugin (mounts /api/auth/* + derives context)
  .use(createElysiaAuthPlugin(auth, { trustProxy: true }))
  // Option B: Derive-only middleware if routes are mounted separately:
  // .derive({ as: 'global' }, createElysiaAuthDerive(auth))
  .get(
    '/api/me',
    ({ seaAuthUser, seaAuthSession }) => ({
      user: seaAuthUser,
      sessionId: seaAuthSession?.id,
    }),
    {
      beforeHandle: requireElysiaAuth(),
    }
  );
```

## Verified Exports & Anti-Hallucination Guardrails

- ONLY import symbols that appear in the Verified Exports list or in https://sea-auth.pages.dev/api-index.json.
- NEVER use subpath imports such as "sea-auth/client", "sea-auth/react", or "sea-auth/adapters/*"; every Sea Auth package exports exclusively from its package root (".").
- NEVER mix Better Auth (`betterAuth()`, `auth.api.getSession`), NextAuth (`NextAuth()`), or Lucia (`new Lucia()`) APIs into Sea Auth code.
- For this topic, install and import directly from `@sea-auth/hono` (v0.1.0).
- Verified symbols for this page: `createHonoAuthHandler`, `createHonoAuthMiddleware`, `requireHonoAuth`.

### Verified Runtime Exports from `@sea-auth/hono@0.1.0` (extracted from `.d.ts`)

| Symbol | Kind | Signature |
| --- | --- | --- |
| `createHonoAuthHandler` | `function` | `function createHonoAuthHandler(auth: AnySeaAuthEngine, options?: AuthHandlerOptions): HonoRouteHandler` |
| `createHonoAuthMiddleware` | `function` | `function createHonoAuthMiddleware(auth: AnySeaAuthEngine, options?: { readonly trustProxy?: boolean; }): HonoMiddlewareHandler` |
| `requireHonoAuth` | `function` | `function requireHonoAuth(options?: RequireHonoAuthOptions): HonoMiddlewareHandler` |
