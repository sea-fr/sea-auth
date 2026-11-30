# `@sea-auth/seakit` — First-Class Native Seakit Integration

`@sea-auth/seakit` is built directly against the audited `@sea/kit` and `@sea/server/kit` contracts (`budhijokos/sea`):
`Handle`, `sequence()`, `RequestEvent`, `AppLocals`, `Cookies`, `ServerRouteModule`, `redirect()`, `error()`, and `fail()`.

## 1. Global Auth Hook (`src/hooks.server.ts`)

```ts
import { sequence } from '@sea/server/kit';
import { createSeaAuthHandle } from '@sea-auth/seakit';
import { auth } from '$lib/server/auth';

export const handle = sequence(
  createSeaAuthHandle(auth)
);
```

What `createSeaAuthHandle(auth)` does automatically:
- Intercepts requests under `auth.config.basePath` (default `/api/auth/*`) and delegates to `@sea-auth/http`.
- Resolves the verified server-side session from `event.request.headers` (with automatic `event.cookies.get(...)` fallback for SSR subrequests).
- Populates `event.locals.session`, `event.locals.user`, and `event.locals.auth` before downstream `sequence()` handlers and loaders execute.
- Transparently appends sliding-session `Set-Cookie` refresh headers onto the outgoing SSR `Response`.

## 2. Optional Dedicated Route Mount (`src/routes/api/auth/[...all]/+server.ts`)

If you prefer explicit file-based routing over hook interception, pass `{ handleAuthRoutes: false }` to `createSeaAuthHandle` and export:

```ts
import { createSeaAuthEndpoint } from '@sea-auth/seakit';
import { auth } from '$lib/server/auth';

export const { GET, POST, PUT, PATCH, DELETE, OPTIONS } = createSeaAuthEndpoint(auth);
```

## 3. Protecting SSR Loaders & Form Actions

```ts
import { error, fail, redirect } from '@sea/server/kit';
import { requirePermission, requireSession } from '@sea-auth/seakit';

export const load = async (event) => {
  const { user, session } = requireSession(event, {
    redirectTo: '/sign-in',
    redirect,
  });
  return { user, sessionId: session.id };
};

export const actions = {
  publish: async (event) => {
    const check = await requirePermission(event, 'posts:publish', {
      asActionFailure: true,
      fail,
      error,
    });
    if ('status' in check) return check; // Seakit ActionFailure(403)
    return { published: true, by: check.user.id };
  },
};
```
