# Zee Official Integration Audit (`ZEE_INTEGRATION_AUDIT.md`)

**Audit Date**: 2026-11-29  
**Target Upstream Repository**: `https://github.com/Zeejs/zee`  
**Target Sea Auth Package**: `@sea-auth/zee` (`packages/integrations/zee`)  
**Audited Zee Workspace Version**: `0.1.0` (`@zee-js/zee`, `@zee-js/auth`, `@zee-js/security`)

---

## 1. Upstream Package Ecosystem & Metadata

Inspection of the official `Zeejs/zee` repository confirms that Zee is a zero-dependency, Elysia-inspired TypeScript backend framework for Bun, Node.js, and Web Fetch runtimes published under the `@zee-js/*` scope:

| Upstream Package | Version | Role in Zee Ecosystem |
| --- | --- | --- |
| `@zee-js/zee` | `0.1.0` | Core `Zee` class, hybrid static + radix-tree router (`HybridRouter`), lifecycle pipeline compiler, lazy `ZeeContext`, cookie handles (`parseCookieHeader`, `serializeSetCookie`), `t` schema builder, and `ZeeError`. |
| `@zee-js/auth` | `0.1.0` | Reference auth plugins (`jwt`, `session`, `apiKey`, `rbac`), `UnauthorizedError` (401), `ForbiddenError` (403), `.derive()` context augmentation, and `.macro()` route guards. |
| `@zee-js/security` | `0.1.0` | Security headers, rate limiting, and CSRF middleware for Zee. |

---

## 2. Factual API Inspection

### A. Framework Initialization & Plugin Architecture
- **Core Instance**: `new Zee(config?: ZeeConfig<Prefix>)`. Exposes `.fetch(request: Request): MaybePromise<Response>`, `.listen(portOrOptions)`, `.stop()`, `.ready()`, and `.compile()`.
- **Plugin Composition**: `app.use(plugin)` accepts:
  1. Another `Zee` instance (`new Zee({ name: '...', seed: ... })`).
  2. A plugin object created via `definePlugin({ name, seed, prefix, setup(app), onStart, onStop })`.
  3. A function `(app: Zee) => MaybePromise<Zee>`.
- **Checksum Deduplication**: Zee computes a deterministic key via `computePluginKey(name, seed)` and deduplicates plugins across diamond dependencies.

### B. Routing & Wildcard Semantics
- `HybridRouter` supports static O(1) lookup, `:param` segments, and terminal wildcard segments (`*` or `*name`).
- `app.all(path, handler)` registers an `'ALL'` method route matched by `compileGeneralHandler` across all HTTP verbs.
- To cover both the base authentication path (`/api/auth`) and all sub-routes (`/api/auth/sign-in`, `/api/auth/session`, plugin routes), a Zee integration must register both `app.all(basePath, handler)` and `app.all(`${basePath}/*`, handler)`.

### C. Request Lifecycle & Hook Scopes
- **Hook Stages (in execution order)**: `request` → `parse` → `transform` → `derive` → `beforeHandle` → `resolve` → *(route handler)* → `afterHandle` → `mapResponse` → `afterResponse` (plus `error` and `trace`).
- **Hook Scopes**: `'local'` (current plugin instance only), `'scoped'` (parent + current), and `'global'` (propagates across the host `Zee` application and child groups).
- **`derive` vs `resolve`**: Both merge returned object properties directly onto `ZeeContext` with full TypeScript inference (`AppendDerivedScope`). `derive` runs before `beforeHandle`; `resolve` runs after `beforeHandle`.
- **Macros (`.macro()`)**: Registers declarative route-level options (e.g., `{ requireAuth: true, roles: ['admin'], permissions: ['users:write'] }`) that expand into `beforeHandle` or `resolve` hooks at route compilation time.

### D. Request Context, Cookies & Response Mapping
- `ZeeContext` provides:
  - `readonly request: Request` (Web Standard `Request`).
  - `readonly path: string`, `readonly route: string`, `readonly url: string`.
  - `params`, `query`, `headers` (lowercased key record), `cookie` (`Record<string, CookieHandle>`), `body`.
  - `readonly set: { status: number; headers: Record<string, string>; cookie: Record<string, ZeeCookieEntry> }`.
  - `redirect(url: string, status?: 301 | 302 | 303 | 307 | 308): Response`.
- **Returning Web Standard `Response`**: In `packages/zee/src/core/response.ts`, `mapResponseValue` checks `if (value instanceof Response)` and merges any headers/cookies present on `ctx.set` via `mergeResponseHeaders(res, set, cookieDefaults)`. Therefore, returning Sea Auth's `Response` from `createAuthHandler(auth)` preserves all Sea Auth security headers and `Set-Cookie` headers verbatim.

### E. SSR & Server/Client Boundary Audit
- Zee is strictly a server-side HTTP/WebSocket framework (`@zee-js/zee`) without an SSR template renderer, component tree, or client bundle hydration layer.
- For external SSR frontends (Next.js, Nuxt, SvelteKit, Seakit) talking to a Zee API server, session resolution is 100% request-scoped via `WeakMap<Request, ...>` and standard `Cookie` / `Set-Cookie` headers.

---

## 3. Capability Matrix for `@sea-auth/zee`

| Capability | Status | Integration Notes |
| --- | --- | --- |
| Native Zee Plugin (`zeeSeaAuth` / `createZeeAuthPlugin`) | **Supported** | Registers `seaAuth` decorator, mounts `ALL ${basePath}` & `ALL ${basePath}/*`, derives `{ user, session, seaAuth }` with configurable `scope` (`'global'` default), and wires `onStart`/`onStop`. |
| Framework-Native Auth Handler (`createZeeAuthHandler`) | **Supported** | Routes Web Standard `ctx.request` directly to `@sea-auth/http` `createAuthHandler()`. |
| Request-Scoped Context & Single-Resolution Cache (`createZeeAuthDerive`, `resolveZeeAuth`) | **Supported** | Caches `resolveRequestAuth` per `Request` in a `WeakMap<Request, Promise<ResolvedRequestAuth>>` to prevent duplicate DB queries within a request. |
| Route Macros (`requireAuth`, `requireGuest`, `roles`, `permissions`) | **Supported** | Matches `@zee-js/auth` macro conventions so routes can declare `{ requireAuth: true, roles: ['admin'] }`. |
| Route Protection Guards (`requireZeeAuth`, `requireZeeGuest`, `requireZeeRoles`, `requireZeePermissions`) | **Supported** | Composable `beforeHandle` hooks with 401 vs 403 separation, open-redirect-safe `redirectTo`, and `@sea-auth/rbac` support. |
| Cookie Security & Sliding Session Refresh | **Supported** | Forwards sliding-session `Set-Cookie` headers onto returned `Response` objects and `ctx.set.headers['set-cookie']`. |
| Built-in Framework SSR Rendering | **Not Supported** | Zee has no built-in SSR renderer; documented transparently with guidance for external SSR frontends. |
