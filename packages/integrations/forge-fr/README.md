# `@sea-auth/forge-fr`

Official **ForgeJS** (`@forge-fr/http`, `@forge-fr/core`, `@forge-fr/auth`, `@forge-fr/authorization`) integration for **Sea Auth**.

## Features

- **Native ForgeJS Mounting (`mountForgeAuth` / `forgeAuth`)**: Registers `ALL /api/auth` and `ALL /api/auth/*path` endpoints, global session-resolving middleware, and DI provider registration in one call.
- **Typed Context Keys (`SeaAuthContextKey`, `SeaAuthUserKey`, `SeaAuthSessionKey`, `ForgeAuthIdentityKey`)**: Symbol-backed context state compatible with `ctx.get(key)` / `ctx.set(key, value)` plus safe helper accessors (`getSeaAuth`, `getSeaUser`, `getSeaSession`, `requireSeaAuth`, `getForgeIdentity`).
- **Single-Pass Request Resolution**: Memoizes session resolution per Web Standard `Request` so multiple middlewares, guards, and route handlers never trigger duplicate database queries.
- **`@forge-fr/auth` Strategy Bridge (`createForgeSeaAuthStrategy`)**: Implements ForgeJS's `AuthStrategy` (`authenticate(ctx): Promise<AuthIdentity | null>`) and populates `AuthIdentity` for `@forge-fr/authorization`.
- **Kernel DI & Lifecycle Plugin (`createForgeAuthPlugin`)**: Registers `SeaAuthForgeTokens.auth` into the ForgeJS container and binds `auth.init()` / `auth.destroy()` to `onReady` / `onShutdown`.
- **Authentication & Authorization Guards**: `requireForgeAuth`, `requireForgeGuest`, `requireForgeRoles`, and `requireForgePermissions` with strict `401` vs `403` separation and open-redirect protection.

## Installation

```bash
npm install sea-auth @sea-auth/forge-fr @forge-fr/core @forge-fr/http
```

## Quick Start

```ts
import { createHttpApp } from '@forge-fr/http';
import { SeaAuth, createMemoryAdapter } from 'sea-auth';
import {
  mountForgeAuth,
  getSeaUser,
  requireForgeAuth,
  requireForgeRoles,
} from '@sea-auth/forge-fr';

const auth = SeaAuth({
  secret: process.env.SEA_AUTH_SECRET!,
  trustedOrigins: ['https://app.example.com'],
  database: createMemoryAdapter(),
});

const app = createHttpApp();

// Mount /api/auth/* endpoints + global session middleware
mountForgeAuth(app, auth);

app.get('/api/me', (ctx) => {
  const user = getSeaUser(ctx);
  return ctx.json({ user });
}, {
  middleware: [requireForgeAuth()],
});

app.get('/api/admin/metrics', (ctx) => {
  return ctx.json({ ok: true });
}, {
  middleware: [requireForgeRoles(['admin'])],
});
```

## License

MIT
