---
title: "Sea Framework (Seakit)"
slug: "seakit"
category: "Framework Integrations"
version: "0.1.0"
canonical_url: "https://sea-auth.pages.dev/docs/seakit"
markdown_url: "https://sea-auth.pages.dev/docs/seakit.md"
topic_bundle: "https://sea-auth.pages.dev/llms-frameworks.txt"
api_index: "https://sea-auth.pages.dev/api-index.json"
package: "@sea-auth/seakit"
estimated_tokens: 1339
---
# Sea Framework (Seakit)

> First-class native integration built on @sea/kit and @sea/server/kit with sequence()-composable handles, event.locals hydration, +server.ts endpoints, and RBAC guards.

- **Canonical URL**: https://sea-auth.pages.dev/docs/seakit
- **Markdown URL**: https://sea-auth.pages.dev/docs/seakit.md
- **Topic Bundle**: https://sea-auth.pages.dev/llms-frameworks.txt
- **Category**: Framework Integrations
- **Package**: `@sea-auth/seakit`
- **Package Contract**: https://sea-auth.pages.dev/packages/seakit.md

## 1. Auth Handle Middleware (src/hooks.server.ts) & App.Locals Typing

createSeaAuthHandle(auth, options) acts as the central Seakit server middleware hook. On every incoming request it resolves the session cookie, populates event.locals.user, event.locals.session, and event.locals.auth, appends sliding-session Set-Cookie headers automatically, and (by default when handleAuthRoutes: true) serves all /api/auth/* endpoints directly.

```ts
// File: src/hooks.server.ts
import { sequence } from '@sea/kit/hooks';
import { createSeaAuthHandle } from '@sea-auth/seakit';
import { auth } from './lib/server/auth';

export const handle = sequence(
  createSeaAuthHandle(auth, {
    // Default true: intercepts auth.config.basePath ('/api/auth/*') automatically.
    // Set handleAuthRoutes: false if you prefer mounting createSeaAuthEndpoint() in +server.ts.
    handleAuthRoutes: true,
    trustProxy: true,
  })
);
```

```ts
// File: src/app.d.ts (TypeScript Locals Augmentation)
import type { PublicSession, PublicUser } from 'sea-auth';
import type { SeaAuthLocalsContext } from '@sea-auth/http';

declare global {
  namespace App {
    interface Locals {
      user: PublicUser | null;
      session: PublicSession | null;
      auth: SeaAuthLocalsContext;
    }
  }
}

export {};
```

## 2. Dedicated +server.ts Endpoint, Protected Loaders & Form Actions

```ts
// File: src/routes/api/auth/[...all]/+server.ts (Optional Dedicated Route)
import { createSeaAuthEndpoint } from '@sea-auth/seakit';
import { auth } from '$lib/server/auth';

export const { GET, POST, PUT, PATCH, DELETE, OPTIONS } = createSeaAuthEndpoint(auth);
```

```ts
// File: src/routes/dashboard/+page.server.ts (Loaders & Form Actions)
import { redirect, error, fail } from '@sea/kit';
import { requireSession, requirePermission } from '@sea-auth/seakit';
import { permissionChecker } from '$lib/server/rbac';

export async function load(event) {
  // Redirects unauthenticated browsers safely (validates redirectTo against trustedOrigins)
  const { user, session } = requireSession(event, {
    redirectTo: '/login',
    redirect,
  });

  // Enforces granular RBAC permission before rendering page data
  await requirePermission(event, 'project:read', {
    check: permissionChecker,
    error,
  });

  return { user, sessionId: session.id };
}

export const actions = {
  deleteProject: async (event) => {
    // Returns 403 ActionFailure ({ status: 403, data }) instead of throwing when asActionFailure: true
    const guard = await requirePermission(event, 'project:delete', {
      check: permissionChecker,
      asActionFailure: true,
      fail,
    });
    if ('status' in guard) return guard;

    return { deleted: true, actorId: guard.user.id };
  },
};
```

## Verified Exports & Anti-Hallucination Guardrails

- ONLY import symbols that appear in the Verified Exports list or in https://sea-auth.pages.dev/api-index.json.
- NEVER use subpath imports such as "sea-auth/client", "sea-auth/react", or "sea-auth/adapters/*"; every Sea Auth package exports exclusively from its package root (".").
- NEVER mix Better Auth (`betterAuth()`, `auth.api.getSession`), NextAuth (`NextAuth()`), or Lucia (`new Lucia()`) APIs into Sea Auth code.
- For this topic, install and import directly from `@sea-auth/seakit` (v0.1.0).
- Verified symbols for this page: `createSeaAuthEndpoint`, `createSeaAuthHandle`, `requirePermission`, `requireSession`, `SeakitAuthHttpError`, `SeakitAuthRedirect`.

### Verified Runtime Exports from `@sea-auth/seakit@0.1.0` (extracted from `.d.ts`)

| Symbol | Kind | Signature |
| --- | --- | --- |
| `createSeaAuthEndpoint` | `function` | `function createSeaAuthEndpoint(auth: AnySeaAuthEngine, options?: AuthHandlerOptions): SeakitServerRouteModule` |
| `createSeaAuthHandle` | `function` | `function createSeaAuthHandle(auth: AnySeaAuthEngine, options?: SeakitHandleOptions): SeakitHandle` |
| `requirePermission` | `function` | `function requirePermission(event: SeakitRequestEvent, permission: string, options?: RequirePermissionOptions): Promise<{ readonly session: PublicSession; readonly user: PublicUser; } \| SeakitActionFailureLike<{ readonly…` |
| `requireSession` | `function` | `function requireSession(event: SeakitRequestEvent, options?: RequireSessionOptions): { readonly session: PublicSession; readonly user: PublicUser; }` |
| `SeakitAuthHttpError` | `class` | `class SeakitAuthHttpError extends Error implements SeakitHttpErrorLike` |
| `SeakitAuthRedirect` | `class` | `class SeakitAuthRedirect implements SeakitRedirectLike` |
