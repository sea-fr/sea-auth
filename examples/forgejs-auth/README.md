# Sea Auth + ForgeJS (`@sea-auth/forge-fr`) Example

This example demonstrates a complete authentication and authorization setup in a ForgeJS (`@forge-fr/http`) application using `@sea-auth/forge-fr`.

## What It Demonstrates

1. **Installation & Setup**:
   ```bash
   npm install @sea-auth/core @sea-auth/forge-fr @forge-fr/core @forge-fr/http @forge-fr/auth
   ```
2. **Database Setup**:
   - Uses `createMemoryAdapter()` for deterministic local testing, or swap in `@sea-auth/adapter-postgres`, `@sea-auth/adapter-sqlite`, `@sea-auth/drizzle`, or `@sea-auth/prisma`.
3. **Auth Configuration & Mounting**:
   - Uses `mountForgeAuth(app, auth)` to register `/api/auth` and `/api/auth/*path` routes and attach the ForgeJS session/identity middleware.
4. **Full Lifecycle**:
   - Sign up (`POST /api/auth/sign-up`)
   - Sign in (`POST /api/auth/sign-in`)
   - Public context inspection (`GET /api/me`) using `getForgeUser(ctx)`, `getForgeSession(ctx)`, and `ctx.get(AuthIdentityKey)`
   - Protected route (`GET /api/protected`) using `requireForgeAuth(auth)`
   - Role & permission authorization (`GET /api/admin/audit`) using `requireForgeRole(auth, 'admin')` and `requireForgePermission(auth, 'users:write')`
   - Sign out (`POST /api/auth/sign-out`)
