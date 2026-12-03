# Sea Auth

<p align="center">
  <strong>Authentication Made Simple, Security Made Powerful.</strong><br />
  A modular, lightweight, type-safe, framework-agnostic TypeScript authentication, multi-tenant RBAC, enterprise B2B SSO/SCIM, and frontend UI kit framework across <strong>45 workspace packages</strong> with secure-by-default primitives, Edge &amp; serverless database drivers, ORM bridges, 10 server framework integrations, API keys/JWT/Audit/SAML/SCIM/Admin plugins, and reactive UI bindings.
</p>

<p align="center">
  <a href="https://sea-auth.pages.dev"><strong>🌐 Official Website, Documentation &amp; Interactive Workbench: https://sea-auth.pages.dev</strong></a>
</p>

<p align="center">
  <a href="https://sea-auth.pages.dev"><img src="https://img.shields.io/badge/website-sea--auth.pages.dev-0B666A.svg?logo=cloudflare" alt="Website: sea-auth.pages.dev" /></a>
  <a href="https://github.com/sea-fr/sea-auth/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT" /></a>
  <a href="https://www.typescriptlang.org/"><img src="https://img.shields.io/badge/TypeScript-Strict-blue.svg" alt="TypeScript Strict" /></a>
  <a href="https://nodejs.org/"><img src="https://img.shields.io/badge/node-%3E%3D20.0.0-brightgreen.svg" alt="Node >= 20.0.0" /></a>
  <a href="https://github.com/sea-fr/sea-auth"><img src="https://img.shields.io/badge/packages-45%20workspace%20pkgs-176B87.svg" alt="45 Workspace Packages" /></a>
  <a href="https://github.com/sea-fr/sea-auth/actions"><img src="https://img.shields.io/badge/security-Edge%20%26%20OWASP%20ASVS%20v4.0-darkgreen.svg" alt="Edge & OWASP ASVS Aligned" /></a>
</p>

---

## Highlights

- 🔒 **Secure by Default**: OWASP-aligned Argon2id password hashing (`@noble/hashes`), 256-bit cryptographically secure session tokens, SHA-256 hashed database storage, constant-time comparisons (`constantTimeEqual`), strict `Origin`/`Referer` CSRF protection, and automated secret redaction.
- 🌐 **100% Web Standard Edge Ready**: Core engine, HTTP router, OAuth/OIDC, SAML 2.0, SCIM 2.0, Admin, API Keys, JWT/JWKS, Audit Logs, Hono, Seakit, Cloudflare D1, Turso libSQL, and Upstash Redis REST run natively across **25 Edge-compatible packages** in **Cloudflare Workers**, **Vercel Edge**, **Deno**, **Bun**, and **Node.js >= 20**.
- 🎨 **Reactive Frontend Hooks & Accessible UI Kit**: First-class client bindings for **React 19** (`@sea-auth/react`), **Svelte 5** (`@sea-auth/svelte`), and **Vue 3** (`@sea-auth/vue`), plus WCAG AA Tailwind & headless components (`@sea-auth/ui`).
- 🧩 **Deterministic Plugin DAG**: Micro-kernel architecture with cycle-checked dependency resolution, semantic version constraints, isolated request hooks (`onRequest`, `onBeforeAction`, `onAfterAction`), and LIFO teardown.
- 🗄️ **Database & ORM Agnostic**: Official adapters for **SQLite**, **PostgreSQL**, **MySQL**, **MongoDB**, **Redis**, **Cloudflare D1**, **Turso / libSQL**, and **Upstash Redis REST**, alongside native schema generators and adapters for **Drizzle ORM** and **Prisma**.
- ⚡ **10 First-Class Framework Integrations**: Native adapters and route guards for **Seakit** (`@sea/kit`), **Next.js** (App Router, Server Actions & DAL), **Nuxt** (Nitro/h3), **SvelteKit**, **Hono**, **Elysia**, **Express**, **Fastify**, **Forge**, and **Zee**.
- 🛡️ **Role-Based & Attribute Access Control (RBAC/ABAC)**: Standalone authorization engine (`@sea-auth/rbac`) supporting hierarchical roles, wildcard permissions, dynamic context-aware ABAC policies, and multi-tenant organizations, teams, and invitations.
- 🔑 **Enterprise SSO, Provisioning, MFA & M2M Security**: **SAML 2.0** (`@sea-auth/saml`) with Exclusive C14N & XSW defenses, **SCIM 2.0** (`@sea-auth/scim`) synced with RBAC Teams, **Audited Admin & Impersonation** (`@sea-auth/admin`), OAuth 2.0 / OIDC, Magic Links, OTP, TOTP, WebAuthn Passkeys, Scoped API Keys, Stateless EdDSA/ES256 JWT + JWKS, and Hash-Chained Security Audit Logs.
- 🤖 **AI-Agent Ready**: Standardized plain-text discovery endpoints (`/llm.txt` and `/llm-full.txt`) both in-repo and live at [sea-auth.pages.dev](https://sea-auth.pages.dev/llm.txt) for AI coding tools and LLM workflows.
- 🚀 **Zero Dependency Bloat**: Core engine relies strictly on audited, pure-TypeScript cryptography (`@noble/hashes`) and Web Standard APIs (`Request`, `Response`, `Headers`, `crypto`).

---

## 45 Monorepo Packages (4 Topological Tiers)

Sea Auth is structured as a unified monorepo published across 4 dependency tiers:

| Tier | Architectural Layer | Packages | Description |
| :--- | :--- | :--- | :--- |
| **Tier 1** | **Core Engine** | `sea-auth` | Core authentication engine, session & token rotation manager, Argon2id hasher, crypto primitives, CSRF/origin guard, and plugin DAG manager. |
| **Tier 2** | **Bridges, RBAC & Client** | `@sea-auth/adapters`<br />`@sea-auth/http`<br />`@sea-auth/rbac`<br />`@sea-auth/client` | Unified Data Access Layer (DAL) interfaces, Web Standard HTTP router, standalone RBAC/ABAC multi-tenant authorization engine, and universal browser/SSR client SDK. |
| **Tier 3** | **Databases, ORMs, Plugins & Bindings** | `@sea-auth/sqlite`<br />`@sea-auth/postgres`<br />`@sea-auth/mysql`<br />`@sea-auth/mongodb`<br />`@sea-auth/redis`<br />`@sea-auth/d1`<br />`@sea-auth/libsql`<br />`@sea-auth/upstash`<br />`@sea-auth/drizzle`<br />`@sea-auth/prisma`<br />`@sea-auth/oauth`<br />`@sea-auth/magic-link`<br />`@sea-auth/otp`<br />`@sea-auth/two-factor`<br />`@sea-auth/passkey`<br />`@sea-auth/api-keys`<br />`@sea-auth/jwt`<br />`@sea-auth/audit`<br />`@sea-auth/saml`<br />`@sea-auth/scim`<br />`@sea-auth/admin`<br />`@sea-auth/react`<br />`@sea-auth/svelte`<br />`@sea-auth/vue` | Production database drivers (Node + Edge/Serverless), Drizzle/Prisma ORM adapters & schema generators, first-party auth/security/enterprise/audit plugins, and reactive frontend framework bindings. |
| **Tier 4** | **Providers, Frameworks, UI Kit & CLI** | `@sea-auth/google`<br />`@sea-auth/github`<br />`@sea-auth/microsoft`<br />`@sea-auth/facebook`<br />`@sea-auth/seakit`<br />`@sea-auth/sveltekit`<br />`@sea-auth/nextjs`<br />`@sea-auth/nuxt`<br />`@sea-auth/hono`<br />`@sea-auth/elysia`<br />`@sea-auth/express`<br />`@sea-auth/fastify`<br />`@sea-auth/forge-fr`<br />`@sea-auth/zee`<br />`@sea-auth/ui`<br />`@sea-auth/cli` | Official OAuth identity provider presets, 10 server framework integrations, WCAG AA UI component kit & headless controllers, and developer CLI. |

---

## Quick Start

### 1. Installation

```bash
# Core engine + SQLite adapter + framework integration + client SDK
npm install sea-auth @sea-auth/sqlite @sea-auth/seakit @sea-auth/client

# Or use Drizzle ORM / RBAC
npm install sea-auth @sea-auth/drizzle @sea-auth/rbac
```

### 2. Core Engine Initialization

```ts
import { SeaAuth } from 'sea-auth';
import { createSqliteAdapter } from '@sea-auth/sqlite';
import { rbacPlugin } from '@sea-auth/rbac';

export const auth = SeaAuth({
  appName: 'My Application',
  basePath: '/api/auth',
  secret: process.env.SEA_AUTH_SECRET!,
  trustedOrigins: ['https://app.example.com', 'http://localhost:3000'],
  database: createSqliteAdapter({ dbPath: './sea-auth.db' }),
  session: {
    strategy: 'database',
    maxAge: 60 * 60 * 24 * 7, // 7 days
    updateAge: 60 * 60 * 24,   // 24 hours
    cookie: {
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'lax',
      httpOnly: true,
    },
  },
  plugins: [rbacPlugin()],
});

await auth.init();
```

### 3. Framework Integration Examples

**Seakit (`@sea-auth/seakit`)**:

```ts
// src/hooks.server.ts
import type { Handle } from '@sea/kit';
import { sequence } from '@sea/kit';
import { createSeakitHandler } from '@sea-auth/seakit';
import { auth } from '$lib/server/auth';

export const handle: Handle = sequence(createSeakitHandler(auth), async ({ event, resolve }) => {
  if (event.url.pathname.startsWith('/dashboard') && !event.locals.session) {
    return new Response(null, { status: 302, headers: { Location: '/login' } });
  }
  return resolve(event);
});
```

**Next.js App Router (`@sea-auth/nextjs`)**:

```ts
// app/api/auth/[...sea]/route.ts
import { createNextJsAuthHandler } from '@sea-auth/nextjs';
import { auth } from '@/lib/auth';

export const { GET, POST } = createNextJsAuthHandler(auth);
```

**Express (`@sea-auth/express`)**:

```ts
import express from 'express';
import { createExpressAuthHandler, createExpressAuthMiddleware, requireExpressAuth } from '@sea-auth/express';
import { auth } from './auth';

const app = express();
app.use(express.json());
app.use(createExpressAuthMiddleware(auth));
app.all('/api/auth/*', createExpressAuthHandler(auth));
app.get('/api/profile', requireExpressAuth(), (req, res) => {
  res.json({ user: req.seaAuth?.user });
});
```

---

## Security Architecture & OWASP Alignment

| Threat Category | OWASP ASVS | Sea Auth Defense Implementation |
| :--- | :--- | :--- |
| **Credential Storage** | V2.1 Password Security | Argon2id hashing with OWASP-recommended parameters (`m=65536` KiB, `t=3`, `p=4`) via audited `@noble/hashes/argon2`. |
| **Session Hijacking** | V3.2 Session Binding | 256-bit cryptographically secure random session tokens (CSPRNG). Only SHA-256 hashes enter persistence; raw tokens are never stored. |
| **CSRF & Origin Spoofing** | V4.2 Token Generation | Automated strict verification of `Origin` and `Referer` headers against `trustedOrigins` for all state-changing requests. |
| **Timing Attacks** | V2.8 Password Verification | Constant-time byte-by-byte comparisons (`crypto.timingSafeEqual`) for all token, OTP, and signature verifications. |
| **Information Disclosure** | V13.1 Generic Exceptions | Typed error hierarchy (`SeaAuthSecurityError`, `SeaAuthValidationError`) with automatic redaction of secrets, hashes, and internal stack traces. |
| **Brute Force & Flooding** | V2.2 Rate Limiting | Built-in sliding-window rate limiter per IP and identifier on sensitive auth routes (`/sign-in`, `/sign-up`, `/otp`, `/two-factor`). |

---

## Developer CLI (`@sea-auth/cli`)

```bash
# Initialize a new Sea Auth configuration interactively
npx @sea-auth/cli init

# Generate production Drizzle or Prisma schemas
npx @sea-auth/cli generate:schema --orm drizzle --driver postgres --out ./src/db/auth-schema.ts
npx @sea-auth/cli generate:schema --orm prisma --driver mysql --out ./prisma/auth.prisma

# Audit configuration and environment health
npx @sea-auth/cli check

# Run pending database migrations
npx @sea-auth/cli migrate --driver sqlite --db ./sea-auth.db
```

---

## Website, Documentation & AI Agent Endpoints

Explore interactive guides, live API playground, security audits, and adapter benchmarks on our official website:

- **Live Website & Interactive Workbench**: [https://sea-auth.pages.dev](https://sea-auth.pages.dev)
- **Interactive Workbench Modules**: [https://sea-auth.pages.dev/workbench](https://sea-auth.pages.dev/workbench)
- **In-Repo Architecture & Roadmaps**: [`docs/`](./docs)
- **Feature & Competitor Matrix**: [`docs/audits/SEA_AUTH_FEATURE_MATRIX.md`](./docs/audits/SEA_AUTH_FEATURE_MATRIX.md)
- **Framework Adapter Contract**: [`docs/audits/SEA_AUTH_FRAMEWORK_ADAPTER_CONTRACT.md`](./docs/audits/SEA_AUTH_FRAMEWORK_ADAPTER_CONTRACT.md)
- **AI Agent Index (`llm.txt`)**: [https://sea-auth.pages.dev/llm.txt](https://sea-auth.pages.dev/llm.txt) ([in-repo copy](./docs/llms/llm.txt))
- **AI Agent Full Corpus (`llm-full.txt`)**: [https://sea-auth.pages.dev/llm-full.txt](https://sea-auth.pages.dev/llm-full.txt) ([in-repo copy](./docs/llms/llm-full.txt))

---

## Verification & Benchmarks

```bash
# Build ESM, CJS, and TypeScript declarations for all 45 packages
npm run build:packages

# Strict TypeScript typechecking across all 45 packages
npm run lint

# Run unit, integration, Edge compatibility, API freeze, and OWASP adversarial test suites
npm run test

# Verify 45-package release readiness
npm run release:check

# Run engine & database adapter benchmarks
npm run bench
npm run bench:db
```

---

## Contributing, Security & License

- **Official Website**: [https://sea-auth.pages.dev](https://sea-auth.pages.dev)
- **Source Repository**: [https://github.com/sea-fr/sea-auth](https://github.com/sea-fr/sea-auth)
- **Contributing Guide**: Please read [`CONTRIBUTING.md`](./CONTRIBUTING.md) and [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md) before submitting pull requests.
- **Security Policy**: Report security vulnerabilities responsibly as described in [`SECURITY.md`](./SECURITY.md).
- **Changelog**: Track release updates in [`CHANGELOG.md`](./CHANGELOG.md).
- **License**: Released under the [MIT License](./LICENSE).
