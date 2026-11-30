# Framework Integration Gap Analysis (`FRAMEWORK_INTEGRATION_GAP_ANALYSIS.md`)

**Audit Date**: 2026-11-29  
**Scope**: `@sea-auth/forge-fr` (ForgeJS) and `@sea-auth/zee` (Zee)

---

## 1. Capability Comparison & Status Classification

Each capability is classified using the required four-tier status scale:
- **Supported**
- **Partially Supported**
- **Not Supported**
- **Requires Compatibility Layer**

| Integration Requirement | ForgeJS (`@sea-auth/forge-fr`) | Zee (`@sea-auth/zee`) | Technical Analysis & Resolution |
| --- | --- | --- | --- |
| **1. Framework-Native Auth Handler** | **Supported** | **Supported** | Both frameworks use Web Standard `Request` and `Response`. ForgeJS mounts via `app.all(basePath, h)` + `app.all(`${basePath}/*path`, h)`. Zee mounts via `app.all(basePath, h)` + `app.all(`${basePath}/*`, h)`. |
| **2. Request Context Integration** | **Supported** | **Supported** | ForgeJS supports symbol-backed `ContextKey<T>` via `ctx.get`/`ctx.set`. Zee supports `.derive({ scope: 'global' })` and `.decorate()` merging properties directly onto `ZeeContext`. |
| **3. Single-Pass User & Session Resolver** | **Supported** | **Supported** | Both adapters memoize `resolveRequestAuth` per request in a `WeakMap<Request, Promise<ResolvedRequestAuth>>` so middleware, guards, and handlers never duplicate DB lookups. |
| **4. Protected Routes & Auth Guards** | **Supported** | **Supported** | ForgeJS uses `ForgeMiddleware` (`requireForgeAuth`, `requireForgeGuest`). Zee uses `beforeHandle` guards (`requireZeeAuth`, `requireZeeGuest`) and declarative `.macro()` options (`{ requireAuth: true, requireGuest: true }`). |
| **5. Authorization Guards (Roles, Permissions, `@sea-auth/rbac`)** | **Supported** | **Supported** | Both adapters provide role (`any`/`all`) and permission (`all`/`any` + `@sea-auth/rbac` `RbacEngine`) guards with strict 401 vs 403 separation. |
| **6. Native Framework Auth Strategy / Identity Interop** | **Supported** | **Supported** | ForgeJS `@forge-fr/auth` defines `AuthStrategy` and `AuthIdentity` (`AuthIdentityKey`). `@sea-auth/forge-fr` exports `createForgeSeaAuthStrategy()` and populates `AuthIdentity` so `@forge-fr/authorization` works out of the box. Zee `@zee-js/auth` expects `ctx.user` with `{ roles, permissions }`, which `@sea-auth/zee` populates directly. |
| **7. Sliding-Session Cookie & Header Propagation** | **Requires Compatibility Layer** | **Requires Compatibility Layer** | In ForgeJS, handlers may return plain JSON objects (`ctx.json(...)`) or raw `Response` instances; `@sea-auth/forge-fr` both calls `ctx.appendHeader('set-cookie', ...)` and wraps any returned `Response` with `appendSetCookieToResponse()`. In Zee, `ctx.set.headers` is a `Record<string, string>` while `Response` headers support multiple `Set-Cookie` entries; `@sea-auth/zee` attaches the refreshed cookie via `onAfterHandle`/`onMapResponse` and `appendSetCookieToResponse()` so existing cookies are never overwritten. |
| **8. Built-in Framework SSR Rendering** | **Not Supported** | **Not Supported** | Neither ForgeJS nor Zee includes a server-side HTML component renderer or client hydration engine; both are backend HTTP/WebSocket frameworks. Documented transparently without fabricating SSR claims. |
| **9. Standalone Compile-Time Type Safety without Private Registry** | **Requires Compatibility Layer** | **Requires Compatibility Layer** | Because `@forge-fr/*` and `@zee-js/*` may not be installed in every workspace consumer, both `@sea-auth/forge-fr` and `@sea-auth/zee` declare structural TypeScript contracts (`ForgeContextLike`, `ForgeHttpAppLike`, `ZeeAppLike`, `ZeeContextLike`) matching the exact upstream signatures while listing `@forge-fr/*` and `@zee-js/zee` as optional `peerDependencies`. |
| **10. Lifecycle Integration (`init` / `destroy`)** | **Supported** | **Supported** | ForgeJS plugin hooks `onReady` -> `auth.init()` and `onShutdown` -> `auth.destroy()`. Zee plugin hooks `onStart` -> `auth.init()` and `onStop` -> `auth.destroy()`. |

---

## 2. Identified Upstream Gaps & Recommendations

1. **Zee `ctx.set.headers` Single-String Map vs. Multiple `Set-Cookie` Headers**:
   - *Gap*: In `@zee-js/zee`, `ctx.set.headers` is typed as `Record<string, string | undefined>`, whereas `ctx.set.cookie` re-serializes cookies using Zee's own serializer rather than forwarding a pre-serialized `Set-Cookie` header string from Sea Auth.
   - *Solution in `@sea-auth/zee`*: When Sea Auth's `createAuthHandler()` executes, it returns a Web Standard `Response` whose `Headers` instance already contains all `Set-Cookie` headers; Zee's `mapResponseValue` preserves `Response` headers intact. For sliding-session refreshes on regular application routes, `@sea-auth/zee` appends the raw `Set-Cookie` string directly onto the outgoing `Response` inside an `onMapResponse` / `onAfterHandle` hook using `appendSetCookieToResponse()`.
2. **ForgeJS Route Wildcard Parameter Requirement**:
   - *Gap*: `@forge-fr/router` requires named wildcard parameters (`/*path`) rather than bare `/*` and does not match the bare prefix (`/api/auth`) with `/*path` alone.
   - *Solution in `@sea-auth/forge-fr`*: `mountForgeAuth(app, auth)` registers both `app.all(`${basePath}/*path`, handler)` and `app.all(basePath, handler)` (matching the upstream `mountBetterAuth` implementation in `@forge-fr/auth`).
