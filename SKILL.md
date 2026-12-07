---
name: sea-auth
description: Build and audit TypeScript authentication with Sea Auth v0.1.0 (45 npm packages: Core engine, Native/Edge SQL & NoSQL drivers, Drizzle/Prisma ORMs, 10 frameworks, OAuth/Passkeys/2FA/API Keys/JWT/SAML/SCIM/RBAC, and React/Svelte/Vue UI kits). Use whenever adding auth, sessions, database adapters, framework handlers, plugins, or client hooks with Sea Auth, while preventing API hallucinations.
---

# Sea Auth v0.1.0 — AI Agent Skill

> Canonical AI-Native Documentation: https://sea-auth.pages.dev
> Verified 45-Package TypeScript API Index: https://sea-auth.pages.dev/api-index.json
> Public Repository: https://github.com/sea-fr/sea-auth

## 1. Mandatory Token-Efficient Documentation Fetch Protocol

NEVER download `/llms-full.txt` unless explicitly requested (~63k tokens). Always retrieve the smallest exact document using clean Markdown (zero HTML/JS overhead):

1. **Index first**: Fetch `https://sea-auth.pages.dev/llms.txt` to inspect exact token budgets and page URLs.
2. **Single page as Markdown**: Append `.md` (e.g. `https://sea-auth.pages.dev/docs/quick-start.md`) OR send header `Accept: text/markdown` to any `/docs/<slug>` URL.
3. **Topic bundles (when integrating a whole layer)**:
   - `https://sea-auth.pages.dev/llms-core.txt` — Core Engine, Setup & Sessions
   - `https://sea-auth.pages.dev/llms-db.txt` — Databases, Edge Adapters & ORMs
   - `https://sea-auth.pages.dev/llms-frameworks.txt` — Framework Integrations & Starters
   - `https://sea-auth.pages.dev/llms-plugins.txt` — Plugins, Enterprise SSO, API Keys & RBAC
   - `https://sea-auth.pages.dev/llms-frontend.txt` — Client SDK, Frontend Hooks, UI Kits & CLI
   - `https://sea-auth.pages.dev/llms-security.txt` — Security, Full API Reference & Policy
4. **Verify exact exports before writing imports**: Fetch `https://sea-auth.pages.dev/packages/<short-name>.md` (e.g. `/packages/nextjs.md`, `/packages/drizzle.md`) or `https://sea-auth.pages.dev/api-index.json`.

## 2. Hard Anti-Hallucination Rules (Non-Negotiable)

Do NOT invent methods or import paths from Better Auth, NextAuth/Auth.js, or Lucia:

- **FORBIDDEN**: `betterAuth(...) / import { betterAuth } from "better-auth"`  
  **USE INSTEAD**: `import { SeaAuth, defineConfig } from "sea-auth"; const auth = SeaAuth(defineConfig({ ... }));`
- **FORBIDDEN**: `NextAuth(...) / import NextAuth from "next-auth"`  
  **USE INSTEAD**: `import { createNextRouteHandler, getServerSession, requireServerSession } from "@sea-auth/nextjs";`
- **FORBIDDEN**: `new Lucia(...) / import { Lucia } from "lucia"`  
  **USE INSTEAD**: `import { SeaAuth } from "sea-auth"; const auth = SeaAuth({ database, secret });`
- **FORBIDDEN**: `import { ... } from "sea-auth/adapters/drizzle" or "sea-auth/client" or "sea-auth/react"`  
  **USE INSTEAD**: `Import from the dedicated scoped package: "@sea-auth/drizzle", "@sea-auth/prisma", "@sea-auth/client", "@sea-auth/react", etc.`
- **FORBIDDEN**: `auth.api.getSession(...) / auth.handler(request)`  
  **USE INSTEAD**: `Use auth.sessions.validate(...) on core, or mount HTTP handlers via @sea-auth/http (createAuthHandler) or your framework package (@sea-auth/nextjs, @sea-auth/hono, @sea-auth/express, etc.).`
- **FORBIDDEN**: `import { useAuth } from "@sea-auth/react"`  
  **USE INSTEAD**: `import { SeaAuthProvider, useSeaAuth, useSession, useUser, useOrganization, usePermission } from "@sea-auth/react";`
- **FORBIDDEN**: `import { createSeaAuthClient } from "@sea-auth/client"`  
  **USE INSTEAD**: `import { createAuthClient, createClientPlugin, unwrapResult } from "@sea-auth/client";`
- **FORBIDDEN**: `bcrypt / scrypt default password hashing or raw plaintext session tokens in DB`  
  **USE INSTEAD**: `Use built-in Argon2idPasswordHasher / createArgon2idHasher from "sea-auth" and keep session.hashVerifier: true.`

- **Root Entrypoint Only**: Every Sea Auth package exports exclusively from `"."`. Deep subpaths (`sea-auth/client`, `sea-auth/react`, `sea-auth/adapters/*`) DO NOT EXIST.
- **Compile-Time Verification**: Only import symbols present in the package `.md` contract or `/api-index.json`.

## 3. Canonical Implementation Workflow

### Step 1: Initialize Core + Database Adapter

```ts
import { SeaAuth, defineConfig } from 'sea-auth';
import { drizzleAdapter } from '@sea-auth/drizzle';

export const auth = SeaAuth(
  defineConfig({
    secret: process.env.SEA_AUTH_SECRET!, // >= 32 cryptographically random chars
    database: drizzleAdapter(db, { provider: "postgresql", schema }),
    trustedOrigins: [process.env.APP_URL!],
  })
);
```

### Step 2: Mount Framework HTTP Handler & Verify Sessions in DAL

```ts
// Next.js App Router: app/api/auth/[...all]/route.ts
import { createNextRouteHandler } from '@sea-auth/nextjs';
import { auth } from '@/lib/auth';

export const { GET, POST, PUT, PATCH, DELETE } = createNextRouteHandler(auth);
```

```ts
// Next.js Server Component / Server Action (always verify in DAL, never trust cookie presence alone)
import { headers } from 'next/headers';
import { requireServerSession } from '@sea-auth/nextjs';
import { auth } from '@/lib/auth';

const { session, user } = await requireServerSession(auth, headers);
```

```ts
// Hono (Edge / Cloudflare Workers / Bun / Node)
import { Hono } from 'hono';
import { createHonoAuthHandler, createHonoAuthMiddleware, requireHonoAuth } from '@sea-auth/hono';

app.all("/api/auth/*", createHonoAuthHandler(auth));
app.use("/api/*", createHonoAuthMiddleware(auth));
app.get("/api/me", requireHonoAuth(), (c) => c.json({ user: c.get("user") }));
```

### Step 3: Connect Typed Frontend Client & React Hooks

```ts
import { createAuthClient } from '@sea-auth/client';

export const authClient = createAuthClient({ baseURL: "/api/auth" });
```

```tsx
import { SeaAuthProvider, useSeaAuth, useSession, useUser } from '@sea-auth/react';
// Note: hook is useSeaAuth (NOT useAuth), factory is createAuthClient (NOT createSeaAuthClient).
```

## 4. Security & Production Checklist

- Never hardcode `secret`; read from `process.env.SEA_AUTH_SECRET` (>= 32 chars).
- Keep default Argon2id password hashing (`@noble/hashes`, OWASP baseline: `memoryCost: 19456`, `timeCost: 2`, `parallelism: 1`) and `session.hashVerifier: true` (SHA-256 opaque session tokens in DB).
- Configure explicit `trustedOrigins` for CSRF/Origin validation; never wildcard untrusted origins with credentials.
- In Next.js `middleware.ts`, `hasSessionCookie()` is only an optimistic UX hint — always enforce real session verification in Server Components/Actions/Route Handlers with `getServerSession()` or `requireServerSession()`.
- Never log raw session tokens, verification tokens, or unredacted config; use `redactConfig()` from `sea-auth` for diagnostics.

## 5. Verified 45-Package Reference Catalog (v0.1.0)

### Core (1)

- `sea-auth`: `Argon2idPasswordHasher`, `base64ToBytes`, `BruteForceGuard`, `bytesToBase64`, `bytesToBase64Url` — [contract](https://sea-auth.pages.dev/packages/sea-auth.md)

### ORM Adapters (2)

- `@sea-auth/drizzle`: `drizzleAdapter`, `executeDrizzleTransaction`, `generateDrizzleSchema`, `getDrizzleColumn`, `getDrizzleDialectCapabilities` — [contract](https://sea-auth.pages.dev/packages/drizzle.md)
- `@sea-auth/prisma`: `executePrismaTransaction`, `generatePrismaSchema`, `getPrismaDelegate`, `getPrismaProviderCapabilities`, `isPrismaDelegate` — [contract](https://sea-auth.pages.dev/packages/prisma.md)

### Native & Edge Database Adapters (9)

- `@sea-auth/adapters`: `ACCOUNT_DEFAULT_FIELDS`, `assertSafeSqlIdentifier`, `assertStrictString`, `CORE_TABLES`, `generateCoreSqlMigrations` — [contract](https://sea-auth.pages.dev/packages/adapters.md)
- `@sea-auth/sqlite`: `createSqliteAdapter` — [contract](https://sea-auth.pages.dev/packages/sqlite.md)
- `@sea-auth/postgres`: `createPostgresAdapter` — [contract](https://sea-auth.pages.dev/packages/postgres.md)
- `@sea-auth/mysql`: `createMySqlAdapter` — [contract](https://sea-auth.pages.dev/packages/mysql.md)
- `@sea-auth/mongodb`: `createMongoAdapter` — [contract](https://sea-auth.pages.dev/packages/mongodb.md)
- `@sea-auth/redis`: `createHybridRedisAdapter`, `createRedisRateLimitStore`, `createRedisSessionRepository` — [contract](https://sea-auth.pages.dev/packages/redis.md)
- `@sea-auth/d1`: `createD1Adapter` — [contract](https://sea-auth.pages.dev/packages/d1.md)
- `@sea-auth/libsql`: `createLibSqlAdapter` — [contract](https://sea-auth.pages.dev/packages/libsql.md)
- `@sea-auth/upstash`: `createHybridUpstashAdapter`, `createUpstashRateLimitStore`, `createUpstashRedisClient`, `createUpstashSessionRepository` — [contract](https://sea-auth.pages.dev/packages/upstash.md)

### Framework Integrations (11)

- `@sea-auth/http`: `appendSetCookieToResponse`, `applyAuthSecurityHeaders`, `createAuthHandler`, `createNodeAuthHandler`, `extractClientIp` — [contract](https://sea-auth.pages.dev/packages/http.md)
- `@sea-auth/seakit`: `createSeaAuthEndpoint`, `createSeaAuthHandle`, `requirePermission`, `requireSession`, `SeakitAuthHttpError` — [contract](https://sea-auth.pages.dev/packages/seakit.md)
- `@sea-auth/express`: `createExpressAuthHandler`, `createExpressAuthMiddleware`, `requireExpressAuth` — [contract](https://sea-auth.pages.dev/packages/express.md)
- `@sea-auth/hono`: `createHonoAuthHandler`, `createHonoAuthMiddleware`, `requireHonoAuth` — [contract](https://sea-auth.pages.dev/packages/hono.md)
- `@sea-auth/fastify`: `createFastifyAuthPlugin`, `requireFastifyAuth` — [contract](https://sea-auth.pages.dev/packages/fastify.md)
- `@sea-auth/elysia`: `createElysiaAuthDerive`, `createElysiaAuthHandler`, `createElysiaAuthPlugin`, `requireElysiaAuth` — [contract](https://sea-auth.pages.dev/packages/elysia.md)
- `@sea-auth/nextjs`: `createNextRouteHandler`, `getServerSession`, `hasSessionCookie`, `NextAuthRedirectError`, `NextAuthUnauthorizedError` — [contract](https://sea-auth.pages.dev/packages/nextjs.md)
- `@sea-auth/nuxt`: `createNuxtAuthHandler`, `createNuxtAuthMiddleware`, `getNuxtSession`, `NuxtAuthHttpError`, `NuxtAuthRedirectError` — [contract](https://sea-auth.pages.dev/packages/nuxt.md)
- `@sea-auth/sveltekit`: `createSvelteKitAuthEndpoint`, `createSvelteKitHandle`, `requireSvelteKitSession`, `SvelteKitAuthHttpError`, `SvelteKitAuthRedirect` — [contract](https://sea-auth.pages.dev/packages/sveltekit.md)
- `@sea-auth/forge-fr`: `buildForgeAuthIdentity`, `createForgeAuthHandler`, `createForgeAuthMiddleware`, `createForgeAuthPlugin`, `createForgeContextKey` — [contract](https://sea-auth.pages.dev/packages/forge-fr.md)
- `@sea-auth/zee`: `createZeeAuthDerive`, `createZeeAuthHandler`, `createZeeAuthPlugin`, `enrichZeeUser`, `getZeeAuth` — [contract](https://sea-auth.pages.dev/packages/zee.md)

### Plugins & Authorization (16)

- `@sea-auth/oauth`: `assertSafeProviderUrl`, `base64UrlToBytes`, `computePkceChallengeS256`, `createMemoryOAuthStateStore`, `generatePkcePair` — [contract](https://sea-auth.pages.dev/packages/oauth.md)
- `@sea-auth/google`: `createGoogleProvider`, `googlePlugin` — [contract](https://sea-auth.pages.dev/packages/google.md)
- `@sea-auth/github`: `createGitHubProvider`, `githubPlugin` — [contract](https://sea-auth.pages.dev/packages/github.md)
- `@sea-auth/microsoft`: `createMicrosoftProvider`, `microsoftPlugin` — [contract](https://sea-auth.pages.dev/packages/microsoft.md)
- `@sea-auth/facebook`: `createFacebookProvider`, `facebookPlugin` — [contract](https://sea-auth.pages.dev/packages/facebook.md)
- `@sea-auth/magic-link`: `createMemoryMagicLinkStore`, `magicLinkPlugin` — [contract](https://sea-auth.pages.dev/packages/magic-link.md)
- `@sea-auth/otp`: `createMemoryOtpStore`, `emailOtpPlugin`, `generateNumericOtp`, `normalizeAndValidatePhone`, `otpPlugin` — [contract](https://sea-auth.pages.dev/packages/otp.md)
- `@sea-auth/two-factor`: `buildTotpUri`, `createMemoryTwoFactorStore`, `decodeBase32`, `decryptTotpSecret`, `encodeBase32` — [contract](https://sea-auth.pages.dev/packages/two-factor.md)
- `@sea-auth/passkey`: `base64UrlToBytes`, `createMemoryPasskeyStore`, `normalizeEcdsaP256Signature`, `passkeyPlugin`, `verifyAuthenticatorData` — [contract](https://sea-auth.pages.dev/packages/passkey.md)
- `@sea-auth/api-keys`: `apiKeysPlugin`, `assertValidPrefix`, `createMemoryApiKeyStore`, `extractApiKeyFromHeaders`, `hasAllApiKeyScopes` — [contract](https://sea-auth.pages.dev/packages/api-keys.md)
- `@sea-auth/jwt`: `assertSafeJwksUrl`, `createMemoryJwtKeyStore`, `createRemoteJwksVerifier`, `generateManagedSigningKey`, `jwtPlugin` — [contract](https://sea-auth.pages.dev/packages/jwt.md)
- `@sea-auth/audit`: `assertSafeWebhookUrl`, `AUDIT_GENESIS_HASH`, `auditPlugin`, `computeAuditEntryHash`, `createMemoryAuditStore` — [contract](https://sea-auth.pages.dev/packages/audit.md)
- `@sea-auth/saml`: `canonicalizeExclusive`, `createEntraSamlProvider`, `createGoogleWorkspaceSamlProvider`, `createMemorySamlReplayStore`, `createMemorySamlRequestStore` — [contract](https://sea-auth.pages.dev/packages/saml.md)
- `@sea-auth/scim`: `compileScimFilter`, `createMemoryScimStore`, `SCIM_ERROR_SCHEMA`, `SCIM_GROUP_SCHEMA`, `SCIM_LIST_SCHEMA` — [contract](https://sea-auth.pages.dev/packages/scim.md)
- `@sea-auth/admin`: `adminPlugin` — [contract](https://sea-auth.pages.dev/packages/admin.md)
- `@sea-auth/rbac`: `compileRoleRegistry`, `createMemoryRbacStore`, `createRbac`, `DEFAULT_SAAS_ROLES`, `DEFAULT_SAAS_STATEMENTS` — [contract](https://sea-auth.pages.dev/packages/rbac.md)

### Client SDK, Hooks & UI Kits (5)

- `@sea-auth/client`: `createAuthClient`, `createClientPlugin`, `createFetchTransport`, `isSeaAuthClientError`, `normalizeBasePath` — [contract](https://sea-auth.pages.dev/packages/client.md)
- `@sea-auth/react`: `createInitialSessionSnapshot`, `normalizeOrganizationRecord`, `SeaAuthProvider`, `useOptionalSeaAuthContext`, `useOrganization` — [contract](https://sea-auth.pages.dev/packages/react.md)
- `@sea-auth/svelte`: `createOrganizationStore`, `createPermissionStore`, `createSessionStore`, `createSvelteAuth`, `createUserStore` — [contract](https://sea-auth.pages.dev/packages/svelte.md)
- `@sea-auth/vue`: `createSeaAuthPlugin`, `createVueSeaAuth`, `provideSeaAuth`, `runWithSeaAuth`, `SEA_AUTH_INJECTION_KEY` — [contract](https://sea-auth.pages.dev/packages/vue.md)
- `@sea-auth/ui`: `AuthView`, `createMagicLinkController`, `createOrganizationSwitcherController`, `createOtpController`, `createPasskeyController` — [contract](https://sea-auth.pages.dev/packages/ui.md)

### CLI Tooling (1)

- `@sea-auth/cli`: `formatCliHelp`, `formatDoctorReport`, `formatInfoReport`, `isWeakOrPlaceholderSecret`, `parseDoctorArgs` — [contract](https://sea-auth.pages.dev/packages/cli.md)
