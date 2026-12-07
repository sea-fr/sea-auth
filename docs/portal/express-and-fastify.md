---
title: "Express & Fastify"
slug: "express-and-fastify"
category: "Framework Integrations"
version: "0.1.0"
canonical_url: "https://sea-auth.pages.dev/docs/express-and-fastify"
markdown_url: "https://sea-auth.pages.dev/docs/express-and-fastify.md"
topic_bundle: "https://sea-auth.pages.dev/llms-frameworks.txt"
api_index: "https://sea-auth.pages.dev/api-index.json"
package: "@sea-auth/express"
estimated_tokens: 937
---
# Express & Fastify

> Production-tested Express 4/5 middleware and Fastify decorator plugins backed by @sea-auth/http.

- **Canonical URL**: https://sea-auth.pages.dev/docs/express-and-fastify
- **Markdown URL**: https://sea-auth.pages.dev/docs/express-and-fastify.md
- **Topic Bundle**: https://sea-auth.pages.dev/llms-frameworks.txt
- **Category**: Framework Integrations
- **Package**: `@sea-auth/express`
- **Package Contract**: https://sea-auth.pages.dev/packages/express.md

## Express 4 & 5 Middleware, Handler & Route Guards

createExpressAuthMiddleware(auth) attaches req.seaAuth = { auth, user, session } on every request and writes sliding-session Set-Cookie headers to res.

```ts
// File: src/express-server.ts
import express from 'express';
import {
  createExpressAuthHandler,
  createExpressAuthMiddleware,
  requireExpressAuth,
} from '@sea-auth/express';
import { auth } from './auth';

const app = express();

// 1. Mount Sea Auth REST & plugin endpoints on /api/auth
app.use('/api/auth', createExpressAuthHandler(auth));

// 2. Global session middleware populates req.seaAuth
app.use(createExpressAuthMiddleware(auth, { trustProxy: true }));

// 3. Protect API endpoints (401 JSON) or browser pages (302 redirectTo)
app.get('/api/profile', requireExpressAuth(), (req, res) => {
  res.json({
    user: req.seaAuth?.user,
    sessionId: req.seaAuth?.session?.id,
  });
});

app.get('/account', requireExpressAuth({ redirectTo: '/login' }), (req, res) => {
  res.send(`Logged in as ${req.seaAuth?.user?.email}`);
});
```

## Fastify Plugin Decorator, onRequest Hook & preHandler Guard

createFastifyAuthPlugin(auth) decorates request.seaAuth, registers an onRequest session resolution hook, and mounts all /api/auth/* routes.

```ts
// File: src/fastify-server.ts
import Fastify from 'fastify';
import { createFastifyAuthPlugin, requireFastifyAuth } from '@sea-auth/fastify';
import { auth } from './auth';

const fastify = Fastify({ trustProxy: true });

// Registers onRequest middleware hook + /api/auth/* endpoints
await fastify.register(createFastifyAuthPlugin(auth, { mountRoutes: true }));

fastify.get(
  '/api/profile',
  { preHandler: requireFastifyAuth() },
  async (request) => ({
    user: request.seaAuth?.user,
    sessionId: request.seaAuth?.session?.id,
  })
);
```

## Verified Exports & Anti-Hallucination Guardrails

- ONLY import symbols that appear in the Verified Exports list or in https://sea-auth.pages.dev/api-index.json.
- NEVER use subpath imports such as "sea-auth/client", "sea-auth/react", or "sea-auth/adapters/*"; every Sea Auth package exports exclusively from its package root (".").
- NEVER mix Better Auth (`betterAuth()`, `auth.api.getSession`), NextAuth (`NextAuth()`), or Lucia (`new Lucia()`) APIs into Sea Auth code.
- For this topic, install and import directly from `@sea-auth/express` (v0.1.0).
- Verified symbols for this page: `createExpressAuthHandler`, `createExpressAuthMiddleware`, `requireExpressAuth`.

### Verified Runtime Exports from `@sea-auth/express@0.1.0` (extracted from `.d.ts`)

| Symbol | Kind | Signature |
| --- | --- | --- |
| `createExpressAuthHandler` | `function` | `function createExpressAuthHandler(auth: AnySeaAuthEngine, options?: AuthHandlerOptions): ExpressHandler` |
| `createExpressAuthMiddleware` | `function` | `function createExpressAuthMiddleware(auth: AnySeaAuthEngine, options?: { readonly trustProxy?: boolean; }): ExpressHandler` |
| `requireExpressAuth` | `function` | `function requireExpressAuth(options?: RequireExpressAuthOptions): ExpressHandler` |
