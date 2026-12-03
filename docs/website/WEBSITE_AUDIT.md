# Sea Auth — Repository & Website Audit (`WEBSITE_AUDIT.md`)

**Audit Date**: 2026-11-29  
**Audited Workspace Version**: `0.1.0` (Phases 1–7 implemented; Phase 8 not yet implemented)

---

## 1. Monorepo Architecture Overview

The Sea Auth repository is a strict TypeScript monorepo (`pnpm-workspace.yaml` covering `packages/*`, `packages/database/*`, `packages/database/orm/*`, `packages/integrations/*`, `packages/plugins/*`) containing **30 published-ready workspace packages** plus an existing Vite + React 19 + Tailwind CSS v4 frontend application at the repository root (`index.html`, `src/`, `vite.config.ts`).

### Existing Web Stack Reused
Per Section 4 of the specification (*"If a website application already exists in the repository, inspect and reuse its stack"*), this repository already hosts a Vite 8 + React 19 + TypeScript + Tailwind CSS v4 static-buildable web application (`npm run build` outputs a pure static bundle to `dist/`). We reuse and elevate this stack directly so:
- Zero unnecessary framework dependencies are added.
- The website and documentation portal (`src/website/`) remain strictly decoupled from Sea Auth runtime packages (`packages/*`), importing zero runtime code from `sea-auth`.
- The existing interactive Developer Workbench remains accessible under `/workbench` without breaking any prior tooling.

---

## 2. Verified Package Inventory (30 Workspace Packages — All `v0.1.0`)

| Layer | Package Name | Path | Runtime Dependencies | Peer Dependencies |
| --- | --- | --- | --- | --- |
| **Core** | `sea-auth` | `packages/core` | `@noble/hashes` | — |
| **DAL & Schema** | `@sea-auth/adapters` | `packages/database/adapters` | *(none)* | `sea-auth` |
| **Native DB** | `@sea-auth/postgres` | `packages/database/postgres` | `@sea-auth/adapters` | `sea-auth` |
| **Native DB** | `@sea-auth/mysql` | `packages/database/mysql` | `@sea-auth/adapters` | `sea-auth` |
| **Native DB** | `@sea-auth/sqlite` | `packages/database/sqlite` | `@sea-auth/adapters` | `sea-auth` |
| **Native DB** | `@sea-auth/mongodb` | `packages/database/mongodb` | `@sea-auth/adapters` | `sea-auth` |
| **Session/Cache** | `@sea-auth/redis` | `packages/database/redis` | `@sea-auth/adapters` | `sea-auth` |
| **ORM** | `@sea-auth/drizzle` | `packages/database/orm/drizzle` | `@sea-auth/adapters` | `drizzle-orm`, `sea-auth` |
| **ORM** | `@sea-auth/prisma` | `packages/database/orm/prisma` | `@sea-auth/adapters` | `@prisma/client`, `sea-auth` |
| **HTTP Bridge** | `@sea-auth/http` | `packages/integrations/http` | *(none)* | `sea-auth` |
| **Framework** | `@sea-auth/seakit` | `packages/integrations/seakit` | `@sea-auth/http` | `@sea/kit`, `sea-auth` |
| **Framework** | `@sea-auth/hono` | `packages/integrations/hono` | `@sea-auth/http` | `hono`, `sea-auth` |
| **Framework** | `@sea-auth/express` | `packages/integrations/express` | `@sea-auth/http` | `express`, `sea-auth` |
| **Framework** | `@sea-auth/fastify` | `packages/integrations/fastify` | `@sea-auth/http` | `fastify`, `sea-auth` |
| **Framework** | `@sea-auth/elysia` | `packages/integrations/elysia` | `@sea-auth/http` | `elysia`, `sea-auth` |
| **Framework** | `@sea-auth/nextjs` | `packages/integrations/nextjs` | `@sea-auth/http` | `next`, `sea-auth` |
| **Framework** | `@sea-auth/nuxt` | `packages/integrations/nuxt` | `@sea-auth/http` | `h3`, `nuxt`, `sea-auth` |
| **Framework** | `@sea-auth/sveltekit` | `packages/integrations/sveltekit` | `@sea-auth/http` | `@sveltejs/kit`, `sea-auth` |
| **Framework** | `@sea-auth/forge-fr` | `packages/integrations/forge-fr` | `@sea-auth/http` | `@forge-fr/core`, `@forge-fr/http`, `@forge-fr/auth` *(optional)*, `sea-auth` |
| **Framework** | `@sea-auth/zee` | `packages/integrations/zee` | `@sea-auth/http` | `@zee-js/zee`, `@zee-js/auth` *(optional)*, `sea-auth` |
| **Plugin** | `@sea-auth/oauth` | `packages/plugins/oauth` | *(none)* | `sea-auth` |
| **Plugin** | `@sea-auth/google` | `packages/plugins/google` | `@sea-auth/oauth` | `sea-auth` |
| **Plugin** | `@sea-auth/github` | `packages/plugins/github` | `@sea-auth/oauth` | `sea-auth` |
| **Plugin** | `@sea-auth/microsoft` | `packages/plugins/microsoft` | `@sea-auth/oauth` | `sea-auth` |
| **Plugin** | `@sea-auth/facebook` | `packages/plugins/facebook` | `@sea-auth/oauth` | `sea-auth` |
| **Plugin** | `@sea-auth/magic-link` | `packages/plugins/magic-link` | *(none)* | `sea-auth` |
| **Plugin** | `@sea-auth/otp` | `packages/plugins/otp` | *(none)* | `sea-auth` |
| **Plugin** | `@sea-auth/two-factor` | `packages/plugins/two-factor` | *(none)* | `sea-auth` |
| **Plugin** | `@sea-auth/passkey` | `packages/plugins/passkey` | *(none)* | `sea-auth` |
| **Authorization** | `@sea-auth/rbac` | `packages/rbac` | *(none)* | `sea-auth` *(optional)* |
| **Client SDK** | `@sea-auth/client` | `packages/client` | *(none)* | *(none)* |
| **CLI** | `@sea-auth/cli` | `packages/cli` | `@sea-auth/adapters`, `sea-auth` | *(none)* |

---

## 3. Verified Public API Exports

- **Core (`sea-auth`)**: `SeaAuth()`, `SeaAuthEngine`, `createMemoryAdapter()`, `hashPassword()`, `verifyPassword()`, `parseCookieHeader()`, `serializeSessionCookie()`, `redactConfig()`, `validateRequestOrigin()`, `validateRedirectUrl()`, `SeaAuthError` hierarchy, `SeaAuthEventBus`, `PluginManager`, `SEA_AUTH_VERSION`.
- **Native DB**: `createPostgresAdapter()`, `createMySqlAdapter()`, `createSqliteAdapter()`, `createMongoAdapter()`, `createRedisSessionRepository()`, `createRedisRateLimitStore()`, `createHybridRedisAdapter()`.
- **ORMs**: `drizzleAdapter()`, `prismaAdapter()`, `generateDrizzleSchema()`, `mergeDrizzleSchema()`, `generatePrismaSchema()`, `mergePrismaSchema()`.
- **Framework Integrations**:
  - `@sea-auth/http`: `createAuthHandler()`, `createNodeAuthHandler()`
  - `@sea-auth/seakit`: `createSeaAuthHandle()`, `createSeaAuthEndpoint()`, `requireSession()`, `requirePermission()`
  - `@sea-auth/hono`: `createHonoAuthMiddleware()`, `createHonoAuthHandler()`, `requireHonoAuth()`
  - `@sea-auth/express`: `createExpressAuthMiddleware()`, `createExpressAuthHandler()`, `requireExpressAuth()`
  - `@sea-auth/fastify`: `createFastifyAuthPlugin()`, `requireFastifyAuth()`
  - `@sea-auth/elysia`: `createElysiaAuthPlugin()`, `createElysiaAuthHandler()`, `createElysiaAuthDerive()`, `requireElysiaAuth()`
  - `@sea-auth/nextjs`: `createNextRouteHandler()`, `getServerSession()`, `requireServerSession()`, `hasSessionCookie()`
  - `@sea-auth/nuxt`: `createNuxtAuthHandler()`, `createNuxtAuthMiddleware()`, `getNuxtSession()`, `requireNuxtSession()`
  - `@sea-auth/sveltekit`: `createSvelteKitHandle()`, `createSvelteKitAuthEndpoint()`, `requireSvelteKitSession()`
  - `@sea-auth/forge-fr`: `mountForgeAuth()`, `createForgeAuthHandler()`, `createForgeAuthMiddleware()`, `createForgeAuthPlugin()`, `createForgeSeaAuthStrategy()`, `getForgeAuth()`, `getForgeUser()`, `getForgeSession()`, `requireForgeAuth()`, `requireForgeRole()`, `requireForgePermission()`
  - `@sea-auth/zee`: `zeeSeaAuth()`, `createZeeAuthPlugin()`, `createZeeAuthHandler()`, `createZeeAuthDerive()`, `getZeeAuth()`, `getZeeUser()`, `getZeeSession()`, `requireZeeAuth()`, `requireZeeRole()`, `requireZeePermission()`
- **Plugins**: `oauthPlugin()`, `googlePlugin()`, `githubPlugin()`, `microsoftPlugin()`, `facebookPlugin()`, `magicLinkPlugin()`, `otpPlugin()`, `emailOtpPlugin()`, `phoneOtpPlugin()`, `twoFactorPlugin()`, `passkeyPlugin()`, `createRbac()`, `defineAccessControl()`, `rbacPlugin()`.
- **Client SDK (`@sea-auth/client`)**: `createAuthClient()`, `createClientPlugin()`, `unwrapResult()`, `SeaAuthClientError`, `isSeaAuthClientError()`.
- **CLI (`@sea-auth/cli`)**: `sea-auth init`, `sea-auth generate`, `sea-auth migrate`, `sea-auth doctor`, `sea-auth info`.

---

## 4. Known Missing Metadata & Honest Limitations

1. **No Public GitHub Repository URL Configured**: None of the `package.json` files currently define a `repository.url` field and no public GitHub remote is bound in this workspace. Per strict rules, no GitHub URL is fabricated; repository/contribution links route cleanly to internal documentation (`/docs/contributing` and `/docs/changelog`) with explicit instructions for setting `SITE_CONFIG.repositoryUrl` before public release.
2. **Phase 8 Not Yet Implemented**: OWASP adversarial test suite, expanded multi-runtime compatibility matrix, CI/CD npm publish workflows, and formal `v1.0.0` changelog release are explicitly documented as **Planned (Phase 8)** and never misrepresented as completed.
3. **No Fabricated Social Proof**: Zero invented GitHub star counts, npm download figures, security certifications, or testimonials appear anywhere on the website.
