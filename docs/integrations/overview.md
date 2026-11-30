# Sea Auth — Official Framework Integrations (Phase 4)

All official Sea Auth framework integrations follow a strict **zero-core-coupling** boundary:

```
sea-auth (packages/core)             ← Pure TypeScript, zero framework imports
       ▲
@sea-auth/http                       ← Shared Web Standard Fetch handler + Node bridge + OWASP/CSRF guards
       ▲
┌──────┴───────────────────────────────────────────────────────────────┐
│ @sea-auth/seakit   @sea-auth/express   @sea-auth/hono   @sea-auth/fastify │
│ @sea-auth/elysia   @sea-auth/nextjs    @sea-auth/nuxt   @sea-auth/sveltekit │
└──────────────────────────────────────────────────────────────────────┘
```

## Official Packages

| Package | Target Framework | Runtime | Primary Exports |
| --- | --- | --- | --- |
| `@sea-auth/http` | Shared Web Standard / Node | Node 20+, Bun, Deno, Edge | `createAuthHandler`, `resolveRequestAuth`, `createNodeAuthHandler` |
| `@sea-auth/seakit` | **Seakit** (`@sea/kit`, `@sea/server/kit`) | Node, Bun, Edge | `createSeaAuthHandle`, `createSeaAuthEndpoint`, `requireSession`, `requirePermission` |
| `@sea-auth/express` | Express 4 & 5 | Node.js | `createExpressAuthMiddleware`, `createExpressAuthHandler`, `requireExpressAuth` |
| `@sea-auth/hono` | Hono 4+ | Node, Bun, Deno, Edge | `createHonoAuthMiddleware`, `createHonoAuthHandler`, `requireHonoAuth` |
| `@sea-auth/fastify` | Fastify 4 & 5 | Node.js | `createFastifyAuthPlugin`, `requireFastifyAuth` |
| `@sea-auth/elysia` | Elysia 1+ | Bun, Web Standard | `createElysiaAuthPlugin`, `createElysiaAuthHandler`, `createElysiaAuthDerive`, `requireElysiaAuth` |
| `@sea-auth/nextjs` | Next.js 14 & 15 App Router | Node, Edge | `createNextRouteHandler`, `getServerSession`, `requireServerSession`, `hasSessionCookie` |
| `@sea-auth/nuxt` | Nuxt 3 & 4 (Nitro / h3) | Node, Edge | `createNuxtAuthHandler`, `createNuxtAuthMiddleware`, `getNuxtSession`, `requireNuxtSession` |
| `@sea-auth/sveltekit` | SvelteKit 2+ | Node, Edge | `createSvelteKitHandle`, `createSvelteKitAuthEndpoint`, `requireSvelteKitSession` |

---

## Core REST Endpoints Mounted Under `basePath` (default `/api/auth`)

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/health` | Non-sensitive engine readiness & version check |
| `POST` | `/sign-up` | Register user + issue `HttpOnly` session cookie (`201`) |
| `POST` | `/sign-in` | Authenticate user + issue `HttpOnly` session cookie (`200`) |
| `POST` | `/sign-out` | Revoke current session + expire cookie (`Max-Age=0`) |
| `GET` | `/session` | Return verified `{ session, user, refreshed }` + sliding cookie |
| `POST` | `/session/refresh` | Refresh or rotate session token (`{ rotateToken?: boolean }`) |
| `GET` | `/sessions` | List active sessions for authenticated user |
| `DELETE` | `/sessions/:id` | Revoke a single owned session by ID |
| `POST` | `/sessions/revoke` | Revoke a single owned session (`{ sessionId }`) |
| `POST` | `/sessions/revoke-all` | Revoke all sessions (`{ exceptCurrent?: boolean }`) |
| `POST` | `/password/change` | Verify current password, update hash, rotate current session |
| `POST` | `/password/forgot` | Anti-enumeration password reset token request |
| `POST` | `/password/reset` | Consume single-use reset token, update password, revoke all sessions |
| `POST` | `/email/verify/request` | Request email verification token |
| `POST` | `/email/verify` | Consume single-use verification token |
| `PATCH` | `/account` | Update authenticated user profile (`name`, `metadata`) |
| `DELETE` | `/account` | Re-authenticate password, delete account, clear session cookie |
| `*` | `<plugin routes>` | Dynamic plugin routes registered via `auth.matchRoute()` with `requireAuth` support |

---

## Built-In Security Guarantees

1. **CSRF & Origin Enforcement**: Every mutating request (`POST`, `PUT`, `PATCH`, `DELETE`) is validated against `config.trustedOrigins` (including blocking `Origin: null` from sandboxed iframes).
2. **Cookie-First Default**: Raw session tokens are transmitted exclusively in `HttpOnly`, `SameSite=Lax`, `Secure` (production) cookies unless `exposeTokensInBody: true` is explicitly opted into for native/mobile clients.
3. **OWASP Response Headers**: Auth responses always emit `Cache-Control: no-store, no-cache, must-revalidate`, `Pragma: no-cache`, `X-Content-Type-Options: nosniff`, and `Vary: Cookie, Origin`.
4. **IP Spoofing Defense**: `X-Forwarded-For` and `X-Real-IP` headers are ignored unless `trustProxy: true` is explicitly configured.
5. **Open-Redirect Neutralization**: Every `redirectTo` route guard option across all 8 frameworks validates targets through `validateRedirectUrl()` against relative paths and `trustedOrigins`.
6. **Payload & Content-Type Hardening**: JSON body parsing enforces `Content-Type: application/json` and caps payloads at `64 KiB` (`maxBodyBytes`) by default.
7. **Next.js DAL Defense-in-Depth**: `@sea-auth/nextjs` explicitly separates optimistic cookie hints (`hasSessionCookie`) from real Data Access Layer verification (`getServerSession` / `requireServerSession`), protecting against middleware bypass flaws (e.g., CVE-2025-29927).
