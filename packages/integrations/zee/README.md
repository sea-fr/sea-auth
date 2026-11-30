# `@sea-auth/zee`

Official **Zee** (`@zee-js/zee`, `@zee-js/auth`) integration for **Sea Auth**.

## Features

- **Native Zee Plugin (`zeeSeaAuth` / `createZeeAuthPlugin`)**: Conforms to `@zee-js/zee`'s `~zeePlugin: true` contract so `app.use(zeeSeaAuth(auth))` automatically registers `/api/auth` and `/api/auth/*` endpoints, global `.derive()` context, `.macro()` route guards, and `onStart`/`onStop` lifecycle hooks.
- **Single-Pass Request Resolution**: Memoizes session resolution per Web Standard `Request` in a `WeakMap<Request, Promise<ResolvedRequestAuth>>` so `.derive()`, `.macro()`, and `beforeHandle` guards never duplicate database queries.
- **`@zee-js/auth` Subject Interop**: Enriches `ctx.user` with top-level `roles` and `permissions` arrays so `@zee-js/auth` RBAC helpers (`requireRoles`, `requirePermissions`, `rbac()`) work seamlessly alongside Sea Auth's own guards.
- **Declarative Route Macros & `beforeHandle` Guards**: Use `{ requireAuth: true }`, `{ requireGuest: true }`, `{ roles: ['admin'] }`, `{ permissions: ['billing:read'] }`, or standalone `requireZeeAuth`, `requireZeeGuest`, `requireZeeRoles`, and `requireZeePermissions`.

## Installation

```bash
npm install sea-auth @sea-auth/zee @zee-js/zee
```

## Quick Start

```ts
import { Zee } from '@zee-js/zee';
import { SeaAuth, createMemoryAdapter } from 'sea-auth';
import { zeeSeaAuth, requireZeeAuth, requireZeeRoles } from '@sea-auth/zee';

const auth = SeaAuth({
  secret: process.env.SEA_AUTH_SECRET!,
  trustedOrigins: ['https://app.example.com'],
  database: createMemoryAdapter(),
});

const app = new Zee()
  .use(zeeSeaAuth(auth))
  .get('/api/me', ({ user, session }) => ({
    user,
    sessionId: session?.id,
  }), {
    onBeforeHandle: requireZeeAuth(),
  })
  .get('/api/admin', ({ user }) => ({
    adminId: user?.id,
  }), {
    onBeforeHandle: requireZeeRoles(['admin']),
  });
```

## License

MIT
