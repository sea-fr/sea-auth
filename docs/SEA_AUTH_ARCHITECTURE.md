# Sea Auth — System Architecture

> **Tagline**: Authentication Made Simple, Security Made Powerful.  
> **Status**: Phase 1 — Foundation  
> **Runtime Target**: Node.js >= 20, Bun, Deno, and WinterCG Web Standard runtimes (feature-gated where native crypto/Argon2 bindings apply).

---

## 1. Architectural Principles

1. **Zero-Dependency Core**: `sea-auth` (`packages/core`) has zero third-party runtime dependencies and relies exclusively on Web Standard APIs (`URL`, `Headers`, `Request`, `Response`, `crypto.subtle`) plus strict TypeScript primitives.
2. **Strict Layer Separation**: Core owns lifecycle, configuration, errors, events, plugin orchestration, and security invariants. Database drivers, HTTP frameworks, OAuth providers, and RBAC live in isolated packages.
3. **Framework Agnosticism**: Core never imports Express, Hono, Fastify, Elysia, Next.js, Nuxt, SvelteKit, or Seakit. Integrations adapt each framework's request/response primitives onto Core's Web Standard contracts.
4. **Database Agnosticism**: Core interacts strictly with a minimal `DatabaseAdapter` contract. No ORM lock-in; adapters translate domain operations into parameterized queries or native driver calls with optional transaction support.
5. **Secure by Default**: Safe cookie flags, strict origin allowlists, minimum secret entropy checks, OWASP Argon2id baselines, secret redaction in diagnostics, and isolated error serialization are enforced out of the box.
6. **Zero Uncontrolled Global State**: Every `SeaAuth(...)` call creates an isolated engine instance with its own immutable config, event bus, plugin registry, and route table.

---

## 2. Layered Architecture Overview

```
+-----------------------------------------------------------------------+
|                       Developer Applications                          |
|  Node.js | Bun | Hono | Express | Fastify | Elysia | Next | Nuxt |    |
|                          SvelteKit | Seakit                           |
+-----------------------------------+-----------------------------------+
                                    |
        +---------------------------+---------------------------+
        |                                                       |
        v                                                       v
+-------------------------+                           +-------------------------+
| Framework Integrations  |                           |     Client SDK & CLI    |
| @sea-auth/{hono,express,|                           | @sea-auth/client        |
| fastify,elysia,nextjs,  |                           | @sea-auth/cli           |
| nuxt,sveltekit,seakit}  |                           +-------------------------+
+------------+------------+
             | adapts HTTP / SSR / Cookies / Context
             v
+-----------------------------------------------------------------------+
|                          Core Engine (sea-auth)                       |
|  +------------------+  +------------------+  +---------------------+  |
|  | Config & Redact  |  |  Error System    |  |   Typed Event Bus   |  |
|  +------------------+  +------------------+  +---------------------+  |
|  +------------------+  +------------------+  +---------------------+  |
|  |  Plugin Manager  |  |  Route Registry  |  | Security Primitives |  |
|  |  (DAG + Sandbox) |  |  (Collision-Safe)|  |  (Phase 2+)         |  |
|  +------------------+  +------------------+  +---------------------+  |
+-------------------+-------------------------------+-------------------+
                    |                               |
                    v                               v
     +------------------------------+   +-------------------------------+
     |      Plugin Ecosystem        |   |       Database Adapters       |
     | @sea-auth/oauth, google,     |   | @sea-auth/postgres, mysql,    |
     | github, microsoft, passkey,  |   | sqlite, mongodb, redis        |
     | magic-link, email-otp,       |   | (DatabaseAdapter contract)    |
     | two-factor, rbac (standalone)|   +-------------------------------+
     +------------------------------+
```

---

## 3. Monorepo Dependency Graph (DAG)

Packages form a strict Directed Acyclic Graph (DAG). No circular workspace dependencies are allowed.

```
                         sea-auth (packages/core)
                       [Zero runtime dependencies]
                        ^      ^         ^      ^
                        |      |         |      |
        +---------------+      |         |      +------------------+
        |                      |         |                         |
Database Adapters        Plugins    Integrations              Client / CLI
@sea-auth/postgres   @sea-auth/oauth  @sea-auth/hono        @sea-auth/client
@sea-auth/mysql            ^          @sea-auth/express     @sea-auth/cli
@sea-auth/sqlite           |          @sea-auth/fastify
@sea-auth/mongodb    +-----+-----+    @sea-auth/elysia
@sea-auth/redis      |     |     |    @sea-auth/nextjs
                  google github ms    @sea-auth/nuxt
                                      @sea-auth/sveltekit
                     @sea-auth/magic-link   @sea-auth/seakit
                     @sea-auth/email-otp
                     @sea-auth/two-factor
                     @sea-auth/passkey

Independent Module (usable with or without sea-auth):
@sea-auth/rbac  ---(optional peer plugin bridge)---> sea-auth
```

### Phase 1 Workspace Policy
Per monorepo discipline ("Hindari membuat package kosong hanya untuk memenuhi struktur"), Phase 1 instantiates only `packages/core` (`sea-auth`). Subsequent packages are added in Phases 2–7 as their concrete implementations and test suites are built.

---

## 4. Core Engine Component Boundaries (Phase 1)

| Module | Location | Responsibility |
| :--- | :--- | :--- |
| Error System | `packages/core/src/errors/` | Typed `SeaAuthErrorCode` registry, HTTP status map, OWASP-safe public messages, specialized error classes, `toPublicJSON()` scrubber |
| Configuration | `packages/core/src/config/` | Duration parser (`"7d"`, `"15m"`), secure defaults, validation (entropy, Argon2id bounds, trusted origins, `basePath`), `redactConfig()` |
| Event Bus | `packages/core/src/events/` | Strictly typed lifecycle & security audit events, declaration-merged custom events, error-isolated listener execution, recursion guard |
| Plugin Manager | `packages/core/src/plugins/` | Registration, Kahn topological dependency ordering, cycle detection, conflict checks, semver core compatibility, route collision checks, isolated runtime hooks, LIFO teardown |
| Engine Lifecycle | `packages/core/src/engine/` | `SeaAuth(config)` factory, state machine (`created -> initializing -> ready -> shutting_down -> closed`), route matching, secret-free `getDiagnostics()` |

---

## 5. Sea Framework (Seakit) Source Audit & Native Integration Contract

### 5.1 Repository Audit Summary
Audited repository: `https://github.com/budhijokos/sea` (default branch `main`, TypeScript monorepo, packages v0.1.0).

Verified server-side packages relevant to `@sea-auth/seakit`:
- `@sea/kit` (`packages/kit`) — Full-stack runtime, `createSeaHandler`, `defineConfig`, deployment adapters (`adapter-node`, `adapter-cloudflare`, `adapter-vercel`, `adapter-static`, `adapter-auto`).
- `@sea/server/kit` (`packages/server/src/kit.ts`) — Native server primitives re-exported by `@sea/kit`.
- `@sea/router` (`packages/router`) — Route manifests, matchers, and SSR route resolution.

### 5.2 Verified Public Seakit APIs (Observed in Source)

| API Symbol | Source Package | Verified Signature / Behavior |
| :--- | :--- | :--- |
| `RequestEvent<Params, RouteId>` | `@sea/server/kit`, `@sea/kit` | `{ request: Request, url: URL, params, route: { id }, locals: AppLocals, cookies: Cookies, fetch, getClientAddress(), platform?, isDataRequest, isSubRequest, setHeaders(headers) }` |
| `Cookies` | `@sea/server/kit`, `@sea/kit` | `get(name)`, `getAll()`, `set(name, value, opts)` (supports `httpOnly`, `secure`, `sameSite`, `partitioned`, `priority`, `maxAge`, `expires`, `path`, `domain`), `delete(name, opts)`, `serialize(...)` |
| `AppLocals` | `@sea/server/kit`, `@sea/kit` | Extensible interface `interface AppLocals { [key: string]: unknown }` — native request-scoped context container |
| `Handle` | `@sea/server/kit`, `@sea/kit` | `({ event, resolve }) => Response \| Promise<Response>` |
| `sequence(...handlers)` | `@sea/server/kit`, `@sea/kit` | Composes multiple `Handle` hooks sequentially in `hooks.server.ts` |
| `ServerHooks` | `@sea/server/kit`, `@sea/kit` | `{ handle?: Handle, handleError?: HandleError, handleFetch?: HandleFetch }` loaded via `manifest.loadHooksServer` or `createSeaHandler(manifest, { hooks })` |
| `ServerRouteModule` | `@sea/kit` | `{ load?: ServerLoadFn, loader?: ServerLoadFn, actions?: Record<string, ServerActionFn>, GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD, fallback, prerender, ssr, csr }` |
| Control Flow Helpers | `@sea/server/kit`, `@sea/kit` | `error(status, body)`, `redirect(status, location)`, `fail(status, data)`, `json(data, init)`, `text(body, init)` |
| Built-in CSRF Origin Check | `@sea/kit/src/handler.ts` | Verifies `sec-fetch-site !== 'cross-site'` and `origin` against `x-forwarded-host`/`host` when `kit.csrf.checkOrigin` is enabled (default `true`) |

### 5.3 Gaps Identified & Native Integration Contract (No Fictional APIs)
- **Finding**: Seakit does **not** expose a global plugin registry (`app.registerPlugin()`) or IoC dependency injection container. Its official server extensibility primitives are `ServerHooks` (`handle` + `sequence`), `AppLocals` module augmentation, `RequestHandlerFn` endpoint handlers, and `ServerLoadFn` / `ServerActionFn` route modules.
- **Architectural Contract for `@sea-auth/seakit` (Phase 4)**:
  1. **Zero Frontend Runtime Coupling**: Depend only on `@sea/kit` / `@sea/server/kit` types (as peer dependencies) — never import `@sea/dom`, `@sea/compiler`, or `@sea/reactivity` into server auth handlers.
  2. **Native Hook Middleware (`createSeaAuthHandle(auth, options)`)**: Returns a standard Seakit `Handle` composable via `sequence(seaAuthHandle, appHandle)` in `src/hooks.server.ts`. Populates `event.locals.auth`, `event.locals.session`, and `event.locals.user`, and optionally intercepts `config.basePath` routes directly.
  3. **Native Endpoint Handler (`createSeaAuthEndpoint(auth)`)**: Returns `{ GET, POST, PUT, PATCH, DELETE }` compatible with Seakit `ServerRouteModule` for catch-all auth routes (e.g., `src/pages/api/auth/[...all].ts`).
  4. **Native Route & Action Guards (`requireSession(event, opts)`, `requirePermission(event, perm)`)**: Uses Seakit's native `redirect(302, loginUrl)` for SSR page loads and `error(401 | 403, body)` or `fail(...)` for endpoints/actions.
  5. **Type Augmentation**: Publishes optional declaration augmentation for `@sea/server/kit`'s `AppLocals` interface so `event.locals.user` and `event.locals.session` are fully type-safe in every `load` and `actions` handler.
  6. **Cookie Interop**: Writes cookies through Seakit's native `event.cookies.set(...)` / `event.cookies.delete(...)` so `applyEventHeadersToResponse` handles `Set-Cookie` merging cleanly during SSR and streaming.
