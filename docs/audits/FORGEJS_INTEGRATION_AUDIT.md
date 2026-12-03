# ForgeJS Official Integration Audit (`FORGEJS_INTEGRATION_AUDIT.md`)

**Audit Date**: 2026-11-29  
**Target Upstream Repository**: `https://github.com/forge-fr/forgejs`  
**Target Sea Auth Package**: `@sea-auth/forge-fr` (`packages/integrations/forge-fr`)  
**Audited ForgeJS Workspace Version**: `1.0.0` (`@forge-fr/core`, `@forge-fr/http`, `@forge-fr/auth`, `@forge-fr/authorization`)

---

## 1. Upstream Package Ecosystem & Metadata

Inspection of the official `forge-fr/forgejs` repository confirms that ForgeJS is a modular TypeScript backend framework organized under the `@forge-fr/*` npm scope (not a single unscoped `forgejs` package):

| Upstream Package | Version | Role in ForgeJS Ecosystem |
| --- | --- | --- |
| `@forge-fr/core` | `1.0.0` | Application kernel (`createKernel`), DI container (`createToken`, `Container`), plugin system (`definePlugin`), and `ForgeError` hierarchy (`UnauthorizedError`, `ForbiddenError`, `ConfigurationError`). |
| `@forge-fr/http` | `1.0.0` | Web Standard `Request`/`Response` HTTP application (`createHttpApp`, `ForgeHttpApp`), request context (`ForgeContext`), symbol-backed context state (`createContextKey`), and tiered middleware (`ForgeMiddleware`). |
| `@forge-fr/auth` | `1.0.0` | Authentication contracts (`AuthIdentity`, `AuthStrategy`, `createAuthIdentity`, `AuthIdentityKey`, `getAuth`, `requireAuth`, `createAuthMiddleware`) and external auth adapter pattern (`better-auth.ts`). |
| `@forge-fr/authorization` | `1.0.0` | RBAC and policy guards (`requireRoles`, `requirePermissions`, `requireTenantParam`, `createAuthorizationMiddleware`) consuming `getAuth(ctx)` from `@forge-fr/auth`. |
| `@forge-fr/node` / `@forge-fr/bun` / `@forge-fr/edge` | `1.0.0` | Runtime adapters for Node.js (`>=22.18.0`), Bun (`>=1.4.0`), and Cloudflare Workers / Edge Fetch runtimes. |

---

## 2. Factual API Inspection

### A. Application Initialization & Plugin System
- **HTTP App**: Created via `createHttpApp(options?: HttpAppOptions): ForgeHttpApp`. Exposes `app.fetch(request, meta?)`, `app.use(middleware, options?)`, `app.addHook(name, handler, options?)`, `app.get/post/put/patch/delete/all(path, handler, options?)`, `app.group(prefix, callback, options?)`, `app.registerProvider(provider, options?)`, `app.start()`, `app.listen(options)`, `app.close()`, and `app.dispose()`.
- **Kernel Plugins**: Defined via `definePlugin({ name, version, forgeVersion, capabilities, register(ctx, config), onInit, onReady, onShutdown })`.

### B. Middleware & Request Lifecycle
- **Middleware Signature**: `type ForgeMiddleware = (ctx: ForgeContext, next: () => Promise<Response>) => Promise<Response | void> | Response | void`.
- **Middleware Tiers**: `'global' | 'module' | 'group' | 'route'` with numeric `priority`.
- **Lifecycle Hooks**: `onRequest`, `preValidation`, `preHandler`, `preSerialization`, `onSend`, `onError`, `onResponse`.

### C. Routing & Route Handlers
- **Route Handler Signature**: `type ForgeRouteHandler = (ctx: ForgeContext) => Promise<RouteHandlerResult> | RouteHandlerResult`.
- **Wildcard Catch-All Pattern**: Upstream `packages/auth/src/better-auth.ts` demonstrates the official ForgeJS pattern for mounting sub-path authentication handlers:
  ```ts
  app.all(`${normalized}/*path`, handler);
  app.all(normalized, handler);
  ```

### D. Request Context, Headers & Cookies
- `ForgeContext` wraps a Web Standard `readonly request: Request`, `readonly headers: Headers`, `readonly url: URL`, `readonly path: string`, `readonly params: Readonly<Record<string, string>>`, `readonly query: Readonly<Record<string, string>>`, and `readonly remoteAddress?: string`.
- **Typed Context State**: `createContextKey<T>(description)` creates a symbol-backed `ContextKey<T>` read via `ctx.get(key)` and written via `ctx.set(key, value)`.
- **Response Headers & Cookies**: `ctx.setHeader(name, value)`, `ctx.appendHeader('set-cookie', cookieValue)`, `ctx.json(data, init?)`, and `ctx.redirect(location, statusCode?)`. When a handler returns a raw Web Standard `Response`, headers on that `Response` (including multiple `Set-Cookie` headers) are preserved by `@forge-fr/http`.

### E. Error Handling
- `@forge-fr/core` errors extend `ForgeError` with `{ code: string, statusCode: number, expose: boolean, details?: Record<string, unknown> }` and `toPublicJSON()` returning `{ error: { code, message, requestId?, details? } }`.
- `UnauthorizedError` uses `statusCode: 401, code: 'UNAUTHORIZED'`.
- `ForbiddenError` uses `statusCode: 403, code: 'FORBIDDEN'`.

### F. Native Auth & Authorization Bridge
- `@forge-fr/auth` stores the active `AuthIdentity` under `AuthIdentityKey` (`createContextKey<AuthIdentity>('auth.identity')`) with a `WeakMap<ForgeContext, AuthIdentity>` fallback in `setAuthIdentity(ctx, identity)` / `getAuth(ctx)`.
- `@forge-fr/authorization` reads `getAuth(ctx)` and converts `AuthIdentity` (`{ subject, method, sessionId, tenantId, roles, permissions, scopes, claims }`) into an `Actor`.

### G. SSR Support
- ForgeJS is a backend HTTP and WebSocket framework. It does not include a built-in SSR view engine or client hydration runtime.

---

## 3. Capability Matrix for `@sea-auth/forge-fr`

| Capability | Status | Integration Notes |
| --- | --- | --- |
| Framework-Native Auth Handler (`createForgeAuthHandler`, `mountForgeAuth`) | **Supported** | Delegates `ctx.request` and `ctx.remoteAddress` to `@sea-auth/http` `createAuthHandler()` on `basePath` and `${basePath}/*path`. |
| Request Context Integration (`SeaAuthContextKey`, `getSeaAuth`, `getSeaUser`, `getSeaSession`) | **Supported** | Uses `ctx.get`/`ctx.set` with `ContextKey` plus WeakMap fallback and per-request resolution caching. |
| Native `@forge-fr/auth` Strategy (`createForgeSeaAuthStrategy`, `getForgeIdentity`) | **Supported** | Implements `AuthStrategy` (`authenticate(ctx): Promise<AuthIdentity \| null>`) and populates `AuthIdentity` for `@forge-fr/authorization` compatibility. |
| Kernel DI Plugin (`createForgeAuthPlugin`, `SeaAuthForgeTokens`) | **Supported** | Compatible with `@forge-fr/core` `ForgePlugin` (`registerProvider`, `onReady` -> `auth.init()`, `onShutdown` -> `auth.destroy()`). |
| Authentication & Guest Guards (`requireForgeAuth`, `requireForgeGuest`) | **Supported** | Enforces authenticated session or guest state with open-redirect-safe `redirectTo` or 401/403 responses. |
| Authorization Guards (`requireForgeRoles`, `requireForgePermissions`) | **Supported** | Distinct 401 (unauthenticated) vs 403 (forbidden) checks with `any`/`all` modes and optional `@sea-auth/rbac` integration. |
| Cookie & Sliding Session Refresh | **Supported** | Preserves Sea Auth cookie attributes and appends sliding-session `Set-Cookie` via `ctx.appendHeader('set-cookie', ...)` and `appendSetCookieToResponse()`. |
| SSR Integration | **Not Supported** | ForgeJS is a backend-only framework without SSR rendering; documented clearly. |
