# Sea Auth + Zee (`@sea-auth/zee`) Example

This example demonstrates a complete authentication and authorization setup in a Zee (`@zee-js/zee`) application using `@sea-auth/zee`.

## What It Demonstrates

1. **Installation & Setup**:
   ```bash
   npm install @sea-auth/core @sea-auth/zee @zee-js/zee @zee-js/auth
   ```
2. **Database Setup**:
   - Uses `createMemoryAdapter()` for zero-dependency execution, or replace with `@sea-auth/adapter-postgres`, `@sea-auth/adapter-sqlite`, `@sea-auth/drizzle`, or `@sea-auth/prisma`.
3. **Plugin Registration**:
   - Uses `.use(zeeSeaAuth(auth, { basePath: '/api/auth', manageLifecycle: true }))` to derive `ctx.user`, `ctx.session`, and `ctx.auth` globally, mount `/api/auth` and `/api/auth/*`, and define `{ auth, roles, permissions }` route macros.
4. **Full Lifecycle**:
   - Sign up (`POST /api/auth/sign-up`)
   - Sign in (`POST /api/auth/sign-in`)
   - Public context inspection (`GET /api/me`)
   - Guarded routes (`GET /api/protected` via `requireZeeAuth(auth)` and `GET /api/macro-protected` via `{ auth: true }`)
   - Role & permission authorization (`GET /api/admin/metrics` via `{ roles: ['admin'], permissions: ['metrics:read'] }`)
   - Sign out (`POST /api/auth/sign-out`)
