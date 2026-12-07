---
title: "Next.js, Nuxt & SvelteKit"
slug: "nextjs-nuxt-sveltekit"
category: "Framework Integrations"
version: "0.1.0"
canonical_url: "https://sea-auth.pages.dev/docs/nextjs-nuxt-sveltekit"
markdown_url: "https://sea-auth.pages.dev/docs/nextjs-nuxt-sveltekit.md"
topic_bundle: "https://sea-auth.pages.dev/llms-frameworks.txt"
api_index: "https://sea-auth.pages.dev/api-index.json"
package: "@sea-auth/nextjs"
estimated_tokens: 1918
---
# Next.js, Nuxt & SvelteKit

> Complete auth middleware, server hooks, App.Locals typing, and DAL session guards for Next.js App Router, Nuxt (Nitro/h3), and SvelteKit.

- **Canonical URL**: https://sea-auth.pages.dev/docs/nextjs-nuxt-sveltekit
- **Markdown URL**: https://sea-auth.pages.dev/docs/nextjs-nuxt-sveltekit.md
- **Topic Bundle**: https://sea-auth.pages.dev/llms-frameworks.txt
- **Category**: Framework Integrations
- **Package**: `@sea-auth/nextjs`
- **Package Contract**: https://sea-auth.pages.dev/packages/nextjs.md

## Next.js App Router: Route Handler, Edge Middleware & DAL Verification

In Next.js App Router, Sea Auth follows a two-layer defense-in-depth pattern: use hasSessionCookie(request) in middleware.ts (or proxy.ts) for fast Edge UX redirects, and always call getServerSession() or requireServerSession() inside Server Components, Server Actions, and Route Handlers to verify the real session against your database.

```ts
// File: 1. app/api/auth/[...all]/route.ts (Auth Endpoints)
import { createNextRouteHandler } from '@sea-auth/nextjs';
import { auth } from '@/lib/auth';

export const { GET, POST, PUT, PATCH, DELETE } = createNextRouteHandler(auth);
```

```ts
// File: 2. middleware.ts (Edge-Safe Optimistic Cookie Check)
import { NextResponse, type NextRequest } from 'next/server';
import { hasSessionCookie } from '@sea-auth/nextjs';

export function middleware(request: NextRequest) {
  // Optimistic cookie check at the Edge (supports both sea_auth_session and __Host- prefix)
  const hasCookie = hasSessionCookie(request, 'sea_auth_session');

  if (!hasCookie && request.nextUrl.pathname.startsWith('/dashboard')) {
    const loginUrl = new URL('/login', request.url);
    return NextResponse.redirect(loginUrl);
  }

  return NextResponse.next();
}

export const config = {
  matcher: ['/dashboard/:path*'],
};
```

```ts
// File: 3. app/dashboard/page.tsx (DAL-Verified Server Component)
import { headers } from 'next/headers';
import { redirect } from 'next/navigation';
import { requireServerSession } from '@sea-auth/nextjs';
import { auth } from '@/lib/auth';

export default async function DashboardPage() {
  // Verifies real session against the database in the DAL (compatible with Next.js 14 & 15+ async headers())
  const { user, session } = await requireServerSession(auth, headers, {
    redirectTo: '/login',
    redirect,
  });

  return (
    <div>
      <h1>Hello {user.email}</h1>
      <p>Active Session: {session.id}</p>
    </div>
  );
}
```

## SvelteKit: Server Handle Middleware (src/hooks.server.ts), App.Locals & Guards

createSvelteKitHandle(auth, options) integrates directly with SvelteKit hooks.server.ts (composable via sequence()). It populates event.locals.user, event.locals.session, and event.locals.auth, appends sliding-session Set-Cookie headers, and intercepts /api/auth/* routes automatically (or set mountRoutes: false to use createSvelteKitAuthEndpoint(auth) in src/routes/api/auth/[...path]/+server.ts).

```ts
// File: 1. src/hooks.server.ts & src/app.d.ts
// src/hooks.server.ts
import { sequence } from '@sveltejs/kit/hooks';
import { createSvelteKitHandle } from '@sea-auth/sveltekit';
import { auth } from '$lib/server/auth';

export const handle = sequence(
  createSvelteKitHandle(auth, {
    mountRoutes: true, // Set false if using createSvelteKitAuthEndpoint in +server.ts
    trustProxy: true,
  })
);

// src/app.d.ts
// import type { SvelteKitAppLocals } from '@sea-auth/sveltekit';
// declare global {
//   namespace App {
//     interface Locals extends SvelteKitAppLocals {}
//   }
// }
```

```ts
// File: 2. src/routes/dashboard/+page.server.ts (Protected Load & Actions)
import { redirect, error } from '@sveltejs/kit';
import { requireSvelteKitSession } from '@sea-auth/sveltekit';

export async function load(event) {
  const { user, session } = requireSvelteKitSession(event, {
    redirectTo: '/login',
    redirect,
    error,
  });

  return {
    user,
    sessionId: session.id,
  };
}
```

## Nuxt (Nitro / h3): Server Middleware, Catch-All Handler & Route Guards

In Nuxt 3, register createNuxtAuthMiddleware(auth) in server/middleware/auth.ts to hydrate event.context.user, event.context.session, and event.context.seaAuth on every Nitro request, mount createNuxtAuthHandler(auth) on server/api/auth/[...all].ts, and protect API routes with requireNuxtSession(event).

```ts
// File: 1. server/middleware/auth.ts & server/api/auth/[...all].ts
// server/middleware/auth.ts
import { createNuxtAuthMiddleware } from '@sea-auth/nuxt';
import { auth } from '../utils/auth';

export default createNuxtAuthMiddleware(auth, { trustProxy: true });

// server/api/auth/[...all].ts
// import { createNuxtAuthHandler } from '@sea-auth/nuxt';
// import { auth } from '../../utils/auth';
// export default createNuxtAuthHandler(auth);
```

```ts
// File: 2. server/api/profile.get.ts (Protected Nitro Endpoint)
import { getNuxtSession, requireNuxtSession } from '@sea-auth/nuxt';

export default defineEventHandler((event) => {
  // Enforces authenticated session (throws 401 NuxtAuthHttpError or 302 redirect when redirectTo is set)
  const { user, session } = requireNuxtSession(event);

  // Or inspect without throwing on public endpoints via getNuxtSession(event)
  return {
    user,
    sessionId: session.id,
  };
});
```

## Verified Exports & Anti-Hallucination Guardrails

- ONLY import symbols that appear in the Verified Exports list or in https://sea-auth.pages.dev/api-index.json.
- NEVER use subpath imports such as "sea-auth/client", "sea-auth/react", or "sea-auth/adapters/*"; every Sea Auth package exports exclusively from its package root (".").
- NEVER mix Better Auth (`betterAuth()`, `auth.api.getSession`), NextAuth (`NextAuth()`), or Lucia (`new Lucia()`) APIs into Sea Auth code.
- For this topic, install and import directly from `@sea-auth/nextjs` (v0.1.0).
- Verified symbols for this page: `createNextRouteHandler`, `getServerSession`, `hasSessionCookie`, `NextAuthRedirectError`, `NextAuthUnauthorizedError`, `requireServerSession`.
- For Next.js App Router, import `createNextRouteHandler`, `getServerSession`, and `requireServerSession` from `@sea-auth/nextjs` (NOT `next-auth`).

### Verified Runtime Exports from `@sea-auth/nextjs@0.1.0` (extracted from `.d.ts`)

| Symbol | Kind | Signature |
| --- | --- | --- |
| `createNextRouteHandler` | `function` | `function createNextRouteHandler(auth: AnySeaAuthEngine, options?: AuthHandlerOptions): NextRouteHandlers` |
| `getServerSession` | `function` | `function getServerSession(auth: AnySeaAuthEngine, headersSource: NextHeadersSource, options?: { readonly trustProxy?: boolean; }): Promise<ResolvedRequestAuth>` |
| `hasSessionCookie` | `function` | `function hasSessionCookie(requestOrHeaders: Request \| HeadersInput, cookieName?: string): boolean` |
| `NextAuthRedirectError` | `class` | `class NextAuthRedirectError extends Error` |
| `NextAuthUnauthorizedError` | `class` | `class NextAuthUnauthorizedError extends Error` |
| `requireServerSession` | `function` | `function requireServerSession(auth: AnySeaAuthEngine, headersSource: NextHeadersSource, options?: RequireServerSessionOptions): Promise<{ readonly session: PublicSession; readonly user: PublicUser; readonly setCookie?: …` |
