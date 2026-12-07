---
title: "ForgeJS & Zee"
slug: "forgejs-and-zee"
category: "Framework Integrations"
version: "0.1.0"
canonical_url: "https://sea-auth.pages.dev/docs/forgejs-and-zee"
markdown_url: "https://sea-auth.pages.dev/docs/forgejs-and-zee.md"
topic_bundle: "https://sea-auth.pages.dev/llms-frameworks.txt"
api_index: "https://sea-auth.pages.dev/api-index.json"
package: "@sea-auth/forge-fr"
estimated_tokens: 2653
---
# ForgeJS & Zee

> Official Web Standard framework integrations for ForgeJS (@sea-auth/forge-fr) and Zee (@sea-auth/zee) with single-pass session resolution, native error mapping, and RBAC guards.

- **Canonical URL**: https://sea-auth.pages.dev/docs/forgejs-and-zee
- **Markdown URL**: https://sea-auth.pages.dev/docs/forgejs-and-zee.md
- **Topic Bundle**: https://sea-auth.pages.dev/llms-frameworks.txt
- **Category**: Framework Integrations
- **Package**: `@sea-auth/forge-fr`
- **Package Contract**: https://sea-auth.pages.dev/packages/forge-fr.md

## ForgeJS (@sea-auth/forge-fr) — Overview & Compatibility

@sea-auth/forge-fr connects Sea Auth to ForgeJS (@forge-fr/core, @forge-fr/http, @forge-fr/auth, and @forge-fr/authorization v1.0.x). It populates typed ForgeContext keys (SeaAuthUserKey, SeaAuthSessionKey, SeaAuthKey) and bridges directly into ForgeJS AuthIdentityKey so native @forge-fr/authorization middleware works out of the box.

| Package | Supported Peer Versions | SSR Support |
| --- | --- | --- |
| @sea-auth/forge-fr | @forge-fr/core ^1.0.0 · @forge-fr/http ^1.0.0 · @forge-fr/auth ^1.0.0 (optional) | Backend HTTP/WS framework (no built-in SSR renderer) |
| @sea-auth/zee | @zee-js/zee ^0.1.0 · @zee-js/auth ^0.1.0 (optional) | Backend HTTP/WS framework (no built-in SSR renderer) |

## ForgeJS Installation, Mounting & Guards

```bash
// File: Terminal
npm install sea-auth @sea-auth/http @sea-auth/forge-fr @forge-fr/core @forge-fr/http @forge-fr/auth
```

```ts
// File: src/forge-app.ts
import { createHttpApp } from '@forge-fr/http';
import {
  mountForgeAuth,
  getSeaUser,
  getSeaSession,
  requireForgeAuth,
  requireForgeRole,
  requireForgePermission,
} from '@sea-auth/forge-fr';
import { auth } from './auth';

const app = createHttpApp();

// Mounts /api/auth and /api/auth/*path + attaches single-pass session middleware
mountForgeAuth(app, auth, { basePath: '/api/auth' });

app.get('/api/me', async (ctx) => ({
  authenticated: getSeaUser(ctx) !== null,
  user: getSeaUser(ctx),
  sessionId: getSeaSession(ctx)?.id ?? null,
}));

app.get('/api/protected', requireForgeAuth(auth), async (ctx) => {
  const user = getSeaUser(ctx)!;
  return { userId: user.id, email: user.email };
});

app.get(
  '/api/admin/audit',
  requireForgeRole(auth, 'admin'),
  requireForgePermission(auth, 'users:write'),
  async () => ({ ok: true })
);
```

## Zee (@sea-auth/zee) — Installation, Plugin & Route Macros

@sea-auth/zee integrates Sea Auth with Zee (@zee-js/zee and @zee-js/auth v0.1.x) using a native definePlugin-compatible plugin that registers global .derive() context properties (ctx.user, ctx.session, ctx.auth), lifecycle hooks (.onStart() / .onStop()), and declarative route macros ({ auth, roles, permissions }).

```bash
// File: Terminal
npm install sea-auth @sea-auth/http @sea-auth/zee @zee-js/zee @zee-js/auth
```

```ts
// File: src/zee-app.ts
import { Zee } from '@zee-js/zee';
import {
  zeeSeaAuth,
  requireZeeAuth,
  requireZeeRole,
  requireZeePermission,
} from '@sea-auth/zee';
import { auth } from './auth';

const app = new Zee()
  .use(
    zeeSeaAuth(auth, {
      basePath: '/api/auth',
      manageLifecycle: true,
    })
  )
  .get('/api/me', (ctx) => ({
    authenticated: ctx.auth.isAuthenticated,
    user: ctx.user,
    sessionId: ctx.session?.id ?? null,
  }))
  .get(
    '/api/protected',
    (ctx) => ({ userId: ctx.user!.id }),
    { beforeHandle: [requireZeeAuth(auth)] }
  )
  .get(
    '/api/admin/metrics',
    (ctx) => ({ roles: ctx.user?.roles ?? [] }),
    { roles: ['admin'], permissions: ['metrics:read'] }
  );
```

> **Single-pass session resolution & troubleshooting**: Both @sea-auth/forge-fr and @sea-auth/zee cache session resolution per Web Standard Request in a WeakMap, guaranteeing at most 1 database session query even when chaining multiple role and permission guards. Ensure requests from browser clients include Origin headers listed in trustedOrigins for mutating POST/PATCH/DELETE endpoints.

## Verified Exports & Anti-Hallucination Guardrails

- ONLY import symbols that appear in the Verified Exports list or in https://sea-auth.pages.dev/api-index.json.
- NEVER use subpath imports such as "sea-auth/client", "sea-auth/react", or "sea-auth/adapters/*"; every Sea Auth package exports exclusively from its package root (".").
- NEVER mix Better Auth (`betterAuth()`, `auth.api.getSession`), NextAuth (`NextAuth()`), or Lucia (`new Lucia()`) APIs into Sea Auth code.
- For this topic, install and import directly from `@sea-auth/forge-fr` (v0.1.0).
- Verified symbols for this page: `buildForgeAuthIdentity`, `createForgeAuthHandler`, `createForgeAuthMiddleware`, `createForgeAuthPlugin`, `createForgeContextKey`, `createForgeSeaAuthStrategy`, `createForgeToken`, `forgeAuth`, `ForgeAuthError`, `ForgeAuthIdentityKey`, `ForgeForbiddenError`, `ForgeUnauthorizedError` (+18 more in /api-index.json).

### Verified Runtime Exports from `@sea-auth/forge-fr@0.1.0` (extracted from `.d.ts`)

| Symbol | Kind | Signature |
| --- | --- | --- |
| `buildForgeAuthIdentity` | `function` | `function buildForgeAuthIdentity<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession>(user: TUser, session: TSession): ForgeAuthIdentity<TUser, TSession>` |
| `createForgeAuthHandler` | `function` | `function createForgeAuthHandler<TCtx extends ForgeContextLike = ForgeContextLike>(auth: AnySeaAuthEngine, options?: AuthHandlerOptions): (ctx: TCtx) => Promise<Response>` |
| `createForgeAuthMiddleware` | `function` | `function createForgeAuthMiddleware<TCtx extends ForgeContextLike = ForgeContextLike, TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession>(auth: AnySeaAuthEngine, options?: ForgeAuthMidd…` |
| `createForgeAuthPlugin` | `function` | `function createForgeAuthPlugin(auth: AnySeaAuthEngine, options?: CreateForgeAuthPluginOptions): ForgePluginLike` |
| `createForgeContextKey` | `function` | `function createForgeContextKey<T>(description: string): ForgeContextKey<T>` |
| `createForgeSeaAuthStrategy` | `function` | `function createForgeSeaAuthStrategy<TCtx extends ForgeContextLike = ForgeContextLike, TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession>(auth: AnySeaAuthEngine, options?: ForgeSeaAuth…` |
| `createForgeToken` | `function` | `function createForgeToken<T>(description: string): ForgeInjectionToken<T>` |
| `forgeAuth` | `const` | `const forgeAuth: typeof mountForgeAuth` |
| `ForgeAuthError` | `class` | `class ForgeAuthError extends Error` |
| `ForgeAuthIdentityKey` | `const` | `const ForgeAuthIdentityKey: ForgeContextKey<ForgeAuthIdentity>` |
| `ForgeForbiddenError` | `class` | `class ForgeForbiddenError extends ForgeAuthError` |
| `ForgeUnauthorizedError` | `class` | `class ForgeUnauthorizedError extends ForgeAuthError` |
| `getForgeIdentity` | `function` | `function getForgeIdentity<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession>(ctx: ForgeContextLike, identityKey?: ForgeContextKey<ForgeAuthIdentity>): ForgeAuthIdentity<TUser, TSessio…` |
| `getSeaAuth` | `function` | `function getSeaAuth<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession>(ctx: ForgeContextLike): SeaAuthForgeLocals<TUser, TSession> \| undefined` |
| `getSeaSession` | `function` | `function getSeaSession<TSession extends PublicSession = PublicSession>(ctx: ForgeContextLike): TSession \| null` |
| `getSeaUser` | `function` | `function getSeaUser<TUser extends PublicUser = PublicUser>(ctx: ForgeContextLike): TUser \| null` |
| `mountForgeAuth` | `function` | `function mountForgeAuth<TCtx extends ForgeContextLike = ForgeContextLike, TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession>(app: ForgeHttpAppLike<TCtx>, auth: AnySeaAuthEngine, optio…` |
| `requireForgeAuth` | `function` | `function requireForgeAuth<TCtx extends ForgeContextLike = ForgeContextLike>(options?: RequireForgeAuthOptions<TCtx>): ForgeMiddleware<TCtx>` |
| `requireForgeGuest` | `function` | `function requireForgeGuest<TCtx extends ForgeContextLike = ForgeContextLike>(options?: RequireForgeGuestOptions<TCtx>): ForgeMiddleware<TCtx>` |
| `requireForgePermission` | `const` | `const requireForgePermission: typeof requireForgePermissions` |
| `requireForgePermissions` | `function` | `function requireForgePermissions<TCtx extends ForgeContextLike = ForgeContextLike>(permissions: string \| readonly string[], options?: RequireForgePermissionsOptions<TCtx>): ForgeMiddleware<TCtx>` |
| `requireForgeRole` | `const` | `const requireForgeRole: typeof requireForgeRoles` |
| `requireForgeRoles` | `function` | `function requireForgeRoles<TCtx extends ForgeContextLike = ForgeContextLike>(roles: string \| readonly string[], options?: RequireForgeRolesOptions<TCtx>): ForgeMiddleware<TCtx>` |
| `requireSeaAuth` | `function` | `function requireSeaAuth<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession>(ctx: ForgeContextLike): { readonly auth: AnySeaAuthEngine; readonly user: TUser; readonly session: TSession;…` |
| `resolveForgeRequestAuth` | `function` | `function resolveForgeRequestAuth<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession>(auth: AnySeaAuthEngine, ctx: ForgeContextLike, options?: { readonly trustProxy?: boolean; readonly …` |
| `SeaAuthContextKey` | `const` | `const SeaAuthContextKey: ForgeContextKey<SeaAuthForgeLocals>` |
| `SeaAuthForgeTokens` | `const` | `const SeaAuthForgeTokens: Readonly<{ auth: ForgeInjectionToken<AnySeaAuthEngine>; }>` |
| `SeaAuthSessionKey` | `const` | `const SeaAuthSessionKey: ForgeContextKey<PublicSession \| null>` |
| `SeaAuthUserKey` | `const` | `const SeaAuthUserKey: ForgeContextKey<PublicUser \| null>` |
| `setSeaAuthContext` | `function` | `function setSeaAuthContext<TUser extends PublicUser = PublicUser, TSession extends PublicSession = PublicSession>(ctx: ForgeContextLike, locals: SeaAuthForgeLocals<TUser, TSession>, identityKey?: ForgeContextKey<ForgeAu…` |
