# Sea Auth — AI Coding Agent Instructions (AGENTS.md)

> Grounded specification for **Sea Auth v0.1.0** (45 published packages on npm).
> Canonical documentation: https://sea-auth.pages.dev

## 1. How to Fetch Sea Auth Docs (Token-Efficient)

- Start with `https://sea-auth.pages.dev/llms.txt` to pick the smallest relevant topic bundle or page.
- Fetch any page directly as clean Markdown by appending `.md` (e.g., `https://sea-auth.pages.dev/docs/quick-start.md`) or sending header `Accept: text/markdown`.
- Fetch topic bundles instead of the full corpus:
  - `https://sea-auth.pages.dev/llms-core.txt` — Core Engine, Setup & Sessions
  - `https://sea-auth.pages.dev/llms-db.txt` — Databases, Edge Adapters & ORMs
  - `https://sea-auth.pages.dev/llms-frameworks.txt` — Framework Integrations & Starters
  - `https://sea-auth.pages.dev/llms-plugins.txt` — Plugins, Enterprise SSO, API Keys & RBAC
  - `https://sea-auth.pages.dev/llms-frontend.txt` — Client SDK, Frontend Hooks, UI Kits & CLI
  - `https://sea-auth.pages.dev/llms-security.txt` — Security, Full API Reference & Policy
- Always verify exact TypeScript export names and signatures in `https://sea-auth.pages.dev/api-index.json` before writing imports.

## 2. Hard Anti-Hallucination Rules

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

## 3. Core Architecture Defaults

- Sessions are server-side opaque 256-bit tokens stored as SHA-256 verifiers (`hashVerifier: true`) inside HttpOnly cookies.
- Passwords are hashed using Argon2id (`@noble/hashes`) with OWASP baseline parameters (`memoryCost: 19456`, `timeCost: 2`, `parallelism: 1`).
- Every Sea Auth package exports from its root entrypoint (`.`) only — never write deep subpath imports.
- Always pass a cryptographically random `secret` of at least 32 characters from environment variables (`process.env.SEA_AUTH_SECRET`).

## 4. Verified Package Inventory (45 Packages)

- `sea-auth` (Core): `Argon2idPasswordHasher`, `base64ToBytes`, `BruteForceGuard`, `bytesToBase64`, `bytesToBase64Url`, `constantTimeEqual` — [contract](https://sea-auth.pages.dev/packages/sea-auth.md)
- `@sea-auth/adapters` (Database): `ACCOUNT_DEFAULT_FIELDS`, `assertSafeSqlIdentifier`, `assertStrictString`, `CORE_TABLES`, `generateCoreSqlMigrations`, `generateCreateTableSql` — [contract](https://sea-auth.pages.dev/packages/adapters.md)
- `@sea-auth/sqlite` (Database): `createSqliteAdapter` — [contract](https://sea-auth.pages.dev/packages/sqlite.md)
- `@sea-auth/postgres` (Database): `createPostgresAdapter` — [contract](https://sea-auth.pages.dev/packages/postgres.md)
- `@sea-auth/mysql` (Database): `createMySqlAdapter` — [contract](https://sea-auth.pages.dev/packages/mysql.md)
- `@sea-auth/mongodb` (Database): `createMongoAdapter` — [contract](https://sea-auth.pages.dev/packages/mongodb.md)
- `@sea-auth/redis` (Database): `createHybridRedisAdapter`, `createRedisRateLimitStore`, `createRedisSessionRepository` — [contract](https://sea-auth.pages.dev/packages/redis.md)
- `@sea-auth/d1` (Database): `createD1Adapter` — [contract](https://sea-auth.pages.dev/packages/d1.md)
- `@sea-auth/libsql` (Database): `createLibSqlAdapter` — [contract](https://sea-auth.pages.dev/packages/libsql.md)
- `@sea-auth/upstash` (Database): `createHybridUpstashAdapter`, `createUpstashRateLimitStore`, `createUpstashRedisClient`, `createUpstashSessionRepository` — [contract](https://sea-auth.pages.dev/packages/upstash.md)
- `@sea-auth/drizzle` (ORM): `drizzleAdapter`, `executeDrizzleTransaction`, `generateDrizzleSchema`, `getDrizzleColumn`, `getDrizzleDialectCapabilities`, `isDrizzleUniqueConstraintError` — [contract](https://sea-auth.pages.dev/packages/drizzle.md)
- `@sea-auth/prisma` (ORM): `executePrismaTransaction`, `generatePrismaSchema`, `getPrismaDelegate`, `getPrismaProviderCapabilities`, `isPrismaDelegate`, `isPrismaNotFoundError` — [contract](https://sea-auth.pages.dev/packages/prisma.md)
- `@sea-auth/cli` (CLI): `formatCliHelp`, `formatDoctorReport`, `formatInfoReport`, `isWeakOrPlaceholderSecret`, `parseDoctorArgs`, `parseEnvFile` — [contract](https://sea-auth.pages.dev/packages/cli.md)
- `@sea-auth/http` (Framework): `appendSetCookieToResponse`, `applyAuthSecurityHeaders`, `createAuthHandler`, `createNodeAuthHandler`, `extractClientIp`, `isAuthBasePath` — [contract](https://sea-auth.pages.dev/packages/http.md)
- `@sea-auth/seakit` (Framework): `createSeaAuthEndpoint`, `createSeaAuthHandle`, `requirePermission`, `requireSession`, `SeakitAuthHttpError`, `SeakitAuthRedirect` — [contract](https://sea-auth.pages.dev/packages/seakit.md)
- `@sea-auth/express` (Framework): `createExpressAuthHandler`, `createExpressAuthMiddleware`, `requireExpressAuth` — [contract](https://sea-auth.pages.dev/packages/express.md)
- `@sea-auth/hono` (Framework): `createHonoAuthHandler`, `createHonoAuthMiddleware`, `requireHonoAuth` — [contract](https://sea-auth.pages.dev/packages/hono.md)
- `@sea-auth/fastify` (Framework): `createFastifyAuthPlugin`, `requireFastifyAuth` — [contract](https://sea-auth.pages.dev/packages/fastify.md)
- `@sea-auth/elysia` (Framework): `createElysiaAuthDerive`, `createElysiaAuthHandler`, `createElysiaAuthPlugin`, `requireElysiaAuth` — [contract](https://sea-auth.pages.dev/packages/elysia.md)
- `@sea-auth/nextjs` (Framework): `createNextRouteHandler`, `getServerSession`, `hasSessionCookie`, `NextAuthRedirectError`, `NextAuthUnauthorizedError`, `requireServerSession` — [contract](https://sea-auth.pages.dev/packages/nextjs.md)
- `@sea-auth/nuxt` (Framework): `createNuxtAuthHandler`, `createNuxtAuthMiddleware`, `getNuxtSession`, `NuxtAuthHttpError`, `NuxtAuthRedirectError`, `requireNuxtSession` — [contract](https://sea-auth.pages.dev/packages/nuxt.md)
- `@sea-auth/sveltekit` (Framework): `createSvelteKitAuthEndpoint`, `createSvelteKitHandle`, `requireSvelteKitSession`, `SvelteKitAuthHttpError`, `SvelteKitAuthRedirect` — [contract](https://sea-auth.pages.dev/packages/sveltekit.md)
- `@sea-auth/forge-fr` (Framework): `buildForgeAuthIdentity`, `createForgeAuthHandler`, `createForgeAuthMiddleware`, `createForgeAuthPlugin`, `createForgeContextKey`, `createForgeSeaAuthStrategy` — [contract](https://sea-auth.pages.dev/packages/forge-fr.md)
- `@sea-auth/zee` (Framework): `createZeeAuthDerive`, `createZeeAuthHandler`, `createZeeAuthPlugin`, `enrichZeeUser`, `getZeeAuth`, `getZeeSession` — [contract](https://sea-auth.pages.dev/packages/zee.md)
- `@sea-auth/oauth` (Plugin): `assertSafeProviderUrl`, `base64UrlToBytes`, `computePkceChallengeS256`, `createMemoryOAuthStateStore`, `generatePkcePair`, `oauthPlugin` — [contract](https://sea-auth.pages.dev/packages/oauth.md)
- `@sea-auth/google` (Plugin): `createGoogleProvider`, `googlePlugin` — [contract](https://sea-auth.pages.dev/packages/google.md)
- `@sea-auth/github` (Plugin): `createGitHubProvider`, `githubPlugin` — [contract](https://sea-auth.pages.dev/packages/github.md)
- `@sea-auth/microsoft` (Plugin): `createMicrosoftProvider`, `microsoftPlugin` — [contract](https://sea-auth.pages.dev/packages/microsoft.md)
- `@sea-auth/facebook` (Plugin): `createFacebookProvider`, `facebookPlugin` — [contract](https://sea-auth.pages.dev/packages/facebook.md)
- `@sea-auth/magic-link` (Plugin): `createMemoryMagicLinkStore`, `magicLinkPlugin` — [contract](https://sea-auth.pages.dev/packages/magic-link.md)
- `@sea-auth/otp` (Plugin): `createMemoryOtpStore`, `emailOtpPlugin`, `generateNumericOtp`, `normalizeAndValidatePhone`, `otpPlugin`, `phoneOtpPlugin` — [contract](https://sea-auth.pages.dev/packages/otp.md)
- `@sea-auth/two-factor` (Plugin): `buildTotpUri`, `createMemoryTwoFactorStore`, `decodeBase32`, `decryptTotpSecret`, `encodeBase32`, `encryptTotpSecret` — [contract](https://sea-auth.pages.dev/packages/two-factor.md)
- `@sea-auth/passkey` (Plugin): `base64UrlToBytes`, `createMemoryPasskeyStore`, `normalizeEcdsaP256Signature`, `passkeyPlugin`, `verifyAuthenticatorData`, `verifyClientDataJSON` — [contract](https://sea-auth.pages.dev/packages/passkey.md)
- `@sea-auth/api-keys` (Plugin): `apiKeysPlugin`, `assertValidPrefix`, `createMemoryApiKeyStore`, `extractApiKeyFromHeaders`, `hasAllApiKeyScopes`, `matchesApiKeyScope` — [contract](https://sea-auth.pages.dev/packages/api-keys.md)
- `@sea-auth/jwt` (Plugin): `assertSafeJwksUrl`, `createMemoryJwtKeyStore`, `createRemoteJwksVerifier`, `generateManagedSigningKey`, `jwtPlugin`, `signJwtAccessToken` — [contract](https://sea-auth.pages.dev/packages/jwt.md)
- `@sea-auth/audit` (Plugin): `assertSafeWebhookUrl`, `AUDIT_GENESIS_HASH`, `auditPlugin`, `computeAuditEntryHash`, `createMemoryAuditStore`, `createSqlAuditStore` — [contract](https://sea-auth.pages.dev/packages/audit.md)
- `@sea-auth/saml` (Plugin): `canonicalizeExclusive`, `createEntraSamlProvider`, `createGoogleWorkspaceSamlProvider`, `createMemorySamlReplayStore`, `createMemorySamlRequestStore`, `createOktaSamlProvider` — [contract](https://sea-auth.pages.dev/packages/saml.md)
- `@sea-auth/scim` (Plugin): `compileScimFilter`, `createMemoryScimStore`, `SCIM_ERROR_SCHEMA`, `SCIM_GROUP_SCHEMA`, `SCIM_LIST_SCHEMA`, `SCIM_PATCH_SCHEMA` — [contract](https://sea-auth.pages.dev/packages/scim.md)
- `@sea-auth/admin` (Plugin): `adminPlugin` — [contract](https://sea-auth.pages.dev/packages/admin.md)
- `@sea-auth/rbac` (Plugin): `compileRoleRegistry`, `createMemoryRbacStore`, `createRbac`, `DEFAULT_SAAS_ROLES`, `DEFAULT_SAAS_STATEMENTS`, `defineAccessControl` — [contract](https://sea-auth.pages.dev/packages/rbac.md)
- `@sea-auth/client` (Frontend): `createAuthClient`, `createClientPlugin`, `createFetchTransport`, `isSeaAuthClientError`, `normalizeBasePath`, `normalizeBaseUrl` — [contract](https://sea-auth.pages.dev/packages/client.md)
- `@sea-auth/react` (Frontend): `createInitialSessionSnapshot`, `normalizeOrganizationRecord`, `SeaAuthProvider`, `useOptionalSeaAuthContext`, `useOrganization`, `usePermission` — [contract](https://sea-auth.pages.dev/packages/react.md)
- `@sea-auth/svelte` (Frontend): `createOrganizationStore`, `createPermissionStore`, `createSessionStore`, `createSvelteAuth`, `createUserStore` — [contract](https://sea-auth.pages.dev/packages/svelte.md)
- `@sea-auth/vue` (Frontend): `createSeaAuthPlugin`, `createVueSeaAuth`, `provideSeaAuth`, `runWithSeaAuth`, `SEA_AUTH_INJECTION_KEY`, `useOrganization` — [contract](https://sea-auth.pages.dev/packages/vue.md)
- `@sea-auth/ui` (Frontend): `AuthView`, `createMagicLinkController`, `createOrganizationSwitcherController`, `createOtpController`, `createPasskeyController`, `createSignInController` — [contract](https://sea-auth.pages.dev/packages/ui.md)
