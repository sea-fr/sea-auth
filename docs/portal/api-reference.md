---
title: "API & Error Reference"
slug: "api-reference"
category: "Reference"
version: "0.1.0"
canonical_url: "https://sea-auth.pages.dev/docs/api-reference"
markdown_url: "https://sea-auth.pages.dev/docs/api-reference.md"
topic_bundle: "https://sea-auth.pages.dev/llms-security.txt"
api_index: "https://sea-auth.pages.dev/api-index.json"
package: "sea-auth"
estimated_tokens: 7933
---
# API & Error Reference

> Complete verified public exports across sea-auth Core, SeaAuthEngine programmatic server methods, advanced SeaAuthConfig hooks, @sea-auth/http, all 10 framework integrations, and error/redirect classes.

- **Canonical URL**: https://sea-auth.pages.dev/docs/api-reference
- **Markdown URL**: https://sea-auth.pages.dev/docs/api-reference.md
- **Topic Bundle**: https://sea-auth.pages.dev/llms-security.txt
- **Category**: Reference
- **Package**: `sea-auth`
- **Package Contract**: https://sea-auth.pages.dev/packages/sea-auth.md

## Core HTTP Endpoints (@sea-auth/http)

| Method & Path | Operation |
| --- | --- |
| GET /api/auth/health | Non-sensitive engine state and version status. |
| POST /api/auth/sign-up | Register user with Argon2id password hash and issue session cookie. |
| POST /api/auth/sign-in | Verify credentials and issue server-side session cookie. |
| POST /api/auth/sign-out | Revoke current session and emit Clear-Cookie header. |
| GET /api/auth/session | Resolve current verified session and user (sliding refresh). |
| POST /api/auth/session/refresh | Refresh or rotate active session token. |
| GET /api/auth/sessions | List all active sessions for the authenticated user. |
| DELETE /api/auth/sessions/:id | Revoke a single owned session by ID. |
| POST /api/auth/sessions/revoke-all | Revoke all sessions (optional exceptCurrent: true). |
| POST /api/auth/password/change | Change password with current password verification & rotation. |
| POST /api/auth/password/forgot | Trigger anti-enumeration password reset token issuance. |
| POST /api/auth/password/reset | Consume single-use hashed reset token and set new password. |
| POST /api/auth/email/verify/request | Request email verification token. |
| POST /api/auth/email/verify | Verify email with single-use hashed token. |
| PATCH /api/auth/account | Update authenticated user profile name and metadata. |
| POST /api/auth/account/delete (or DELETE /api/auth/account) | Permanently delete account after re-verifying password. |

## Official Plugin HTTP Endpoints

| Plugin | Method & Path (relative to basePath) | Operation |
| --- | --- | --- |
| @sea-auth/oauth | GET /oauth/:provider/authorize | Generate PKCE S256 + state/nonce and redirect (302) to OAuth provider. |
| @sea-auth/oauth | GET /oauth/:provider/callback | Verify state, exchange code, verify OIDC JWKS, link user, and issue session cookie. |
| @sea-auth/magic-link | POST /magic-link/request · POST /magic-link/verify | Issue anti-enumeration magic link and exchange single-use token for session. |
| @sea-auth/otp | POST /otp/email/send · POST /otp/email/verify | Send and verify 6–8 digit Email OTP with attempt lockout. |
| @sea-auth/otp | POST /otp/phone/send · POST /otp/phone/verify | Send and verify 6–8 digit Phone/SMS OTP with cooldown. |
| @sea-auth/two-factor | POST /two-factor/setup · POST /two-factor/verify-setup | Enroll AES-256-GCM encrypted TOTP secret and issue 10 hashed backup codes. |
| @sea-auth/two-factor | POST /two-factor/verify · POST /two-factor/disable | Verify TOTP or backup code challenge and disable 2FA with code verification. |
| @sea-auth/passkey | POST /passkey/register/options · POST /passkey/register/verify | Generate and verify WebAuthn registration ceremony (ES256 / RS256). |
| @sea-auth/passkey | POST /passkey/authenticate/options · POST /passkey/authenticate/verify | Generate and verify WebAuthn assertion ceremony with signCount clone detection. |
| @sea-auth/passkey | GET /passkey/list | List registered passkey credentials for the authenticated user. |
| @sea-auth/rbac | GET /rbac/organizations · POST /rbac/organizations | List user organizations or create a new multi-tenant organization. |
| @sea-auth/rbac | POST /rbac/organizations/members · POST /rbac/invitations/accept · POST /rbac/check | Add members, accept organization invitations, and evaluate RBAC/ABAC permissions. |
| @sea-auth/api-keys | GET /api-keys · POST /api-keys · POST /api-keys/revoke · POST /api-keys/rotate · POST /api-keys/verify | Issue, list, revoke, rotate, and verify prefixed SHA-256 scoped API keys with per-key rate limits and RBAC checks. |
| @sea-auth/jwt | GET /.well-known/jwks.json · POST /jwt/token · POST /jwt/verify · POST /jwt/rotate | Serve public JWKS keys, exchange sessions for EdDSA/ES256 JWTs, verify tokens, and rotate signing keys. |
| @sea-auth/audit | GET /audit/logs | Query fail-closed, secret-redacted, hash-chained security audit logs filtered by category, severity, actor, or org. |
| @sea-auth/saml | GET /saml/:provider/metadata · GET /saml/:provider/login · POST /saml/:provider/acs | Serve SP metadata XML, initiate SP AuthnRequests, and verify Okta/Entra/Google SAML assertions with Exc-C14N & XSW defenses. |
| @sea-auth/scim | GET /scim/v2/{ServiceProviderConfig,Schemas,ResourceTypes} · /scim/v2/Users · /scim/v2/Groups | Tenant-scoped SCIM 2.0 discovery and user/group provisioning synchronized with @sea-auth/rbac organizations and teams. |
| @sea-auth/admin | POST /admin/users/{ban,unban,set-role} · POST /admin/impersonate · POST /admin/impersonate/stop · GET /admin/impersonate/status | Audited admin user lifecycle actions and time-bounded, non-extendable impersonation with rank-ceiling locks. |

## SeaAuthEngine Programmatic Server API & Types

In addition to HTTP routes, the SeaAuthEngine instance returned by SeaAuth(config) exposes a strongly typed programmatic server API for Server Actions, loaders, CLI scripts, background jobs, and custom middleware.

| Method / Property | Input Type | Return Type | Description |
| --- | --- | --- | --- |
| auth.init() | void | Promise<void> | Idempotently initializes database connection and plugin dependency graph. |
| auth.destroy() | void | Promise<void> | Gracefully shuts down plugins (LIFO), disconnects database, and clears event listeners. |
| auth.state | — (getter) | EngineState | Current lifecycle state: "created" \| "initializing" \| "ready" \| "shutting_down" \| "closed". |
| auth.passwordHasher | — (getter) | PasswordHasher | Active password hasher instance (Argon2id by default or custom password.hasher). |
| auth.signUp(input) | SignUpInput | Promise<SignUpResult> | Registers user ({ email, password, name?, metadata?, headers?, ipAddress?, userAgent? }) and returns { user, session, token?, setCookie?, requiresEmailVerification }. |
| auth.signIn(input) | SignInInput | Promise<SignInResult> | Verifies credentials ({ email, password, headers?, ipAddress?, userAgent? }) with Argon2id + lockout guard and returns { user, session, token, setCookie, passwordRehashed }. |
| auth.signOut(input) | SessionLookupInput | Promise<SignOutResult> | Revokes the session resolved from { headers?, sessionToken? } and returns { revoked, clearCookie }. |
| auth.getSession(input) | SessionLookupInput | Promise<ValidatedSessionResult \| null> | Validates session from { headers?, sessionToken? } with sliding refresh; returns { session, user, refreshed, setCookie? } or null. |
| auth.getUser(input) | SessionLookupInput | Promise<PublicUser \| null> | Convenience helper returning the authenticated PublicUser or null. |
| auth.refreshSession(input) | RefreshSessionInput | Promise<RefreshedSessionResult> | Refreshes session expiry and optionally rotates token when rotateToken: true; returns { session, user, rotated, token?, setCookie }. |
| auth.listSessions(input) | SessionLookupInput | Promise<readonly PublicSession[]> | Lists all active non-expired device sessions belonging to the authenticated user. |
| auth.revokeSession(input) | RevokeSessionInput | Promise<boolean> | Revokes a specific session ({ sessionId, headers?, sessionToken? }) owned by the current user. |
| auth.revokeAllSessions(input) | RevokeAllSessionsInput | Promise<number> | Revokes all sessions for the current user (pass exceptCurrent: true to keep current device signed in). |
| auth.changePassword(input) | ChangePasswordInput | Promise<ChangePasswordResult> | Verifies currentPassword, hashes newPassword, rotates session, and revokes other sessions (revokeOtherSessions?: boolean). |
| auth.requestPasswordReset(input) | RequestPasswordResetInput | Promise<RequestPasswordResetResult> | Issues single-use hashed reset token and triggers email.sendPasswordResetEmail; always returns { accepted: true }. |
| auth.resetPassword(input) | ResetPasswordInput | Promise<ResetPasswordResult> | Consumes single-use token ({ token, newPassword }), sets new password, and revokes all existing sessions. |
| auth.requestEmailVerification(input) | RequestEmailVerificationInput | Promise<{ readonly accepted: true }> | Issues single-use email verification token and triggers email.sendVerificationEmail. |
| auth.verifyEmail(input) | VerifyEmailInput | Promise<VerifyEmailResult> | Consumes verification token ({ token }) and marks user emailVerified: true. |
| auth.updateAccount(input) | UpdateAccountInput | Promise<PublicUser> | Updates authenticated user name and sanitized metadata ({ name?, metadata?, headers?, sessionToken? }). |
| auth.deleteAccount(input) | DeleteAccountInput | Promise<DeleteAccountResult> | Re-verifies currentPassword, cascades user deletion, and returns { deleted: true, clearCookie }. |
| auth.getExtension<T>(pluginId) | string | T \| undefined | Retrieves a typed server extension registered by a plugin (e.g., "oauth", "two-factor", "passkey", "rbac"). |
| auth.getRoutes() / auth.matchRoute(method, pathname) | HttpMethod, string | readonly RegisteredPluginRoute[] / RegisteredPluginRoute \| undefined | Inspects or matches registered plugin HTTP route definitions. |
| auth.getDiagnostics() | void | SeaAuthDiagnostics | Returns secret-redacted config, engine state, registered plugins, routes, and event listener count. |

```ts
// File: src/server/programmatic-auth.ts (Direct SeaAuthEngine Server Usage)
import {
  SeaAuth,
  type SignInInput,
  type ValidatedSessionResult,
  type SeaAuthDiagnostics,
} from 'sea-auth';
import { auth } from './auth';

export async function handleServerSideSignIn(request: Request, credentials: SignInInput) {
  await auth.init();

  // 1. Direct programmatic sign-in with request context
  const result = await auth.signIn({
    email: credentials.email,
    password: credentials.password,
    headers: request.headers,
  });

  // 2. Programmatic session resolution from Web Standard Headers or raw token
  const current: ValidatedSessionResult | null = await auth.getSession({
    headers: request.headers,
  });

  // 3. Revoke all other devices while keeping the active session
  const revokedCount: number = await auth.revokeAllSessions({
    headers: request.headers,
    exceptCurrent: true,
  });

  // 4. Safe, secret-redacted diagnostics for admin health checks
  const diagnostics: SeaAuthDiagnostics = auth.getDiagnostics();

  return {
    user: current?.user ?? result.user,
    setCookieHeader: result.setCookie,
    revokedCount,
    engineState: diagnostics.state,
  };
}
```

## Advanced SeaAuthConfig Properties & Custom Hooks

Beyond standard session and cookie settings, SeaAuthConfig supports custom cryptographic hashers, OWASP Argon2id parameter tuning, custom password validators, distributed rate-limit stores, and fine-grained security guards.

| Config Path / Helper | Type Signature | Default / Constraint | Purpose |
| --- | --- | --- | --- |
| password.argon2id | Argon2idConfig ({ memoryCost?, timeCost?, parallelism?, hashLength? }) | OWASP_ARGON2ID_DEFAULTS (19456 KiB, timeCost: 2, parallelism: 1, 32B) | Tunes Argon2id parameters; enforced against OWASP_ARGON2ID_MINIMUMS (memoryCost >= 12288 KiB, timeCost >= 2). |
| password.rehashOnSignIn | boolean | true | Automatically upgrades existing password hashes on sign-in when Argon2id parameters are increased. |
| password.hasher | PasswordHasher ({ hash(password), verify(password, hash), needsRehash?(hash) }) | Argon2idPasswordHasher | Overrides password hashing implementation (e.g., native @node-rs/argon2 or Bun.password). |
| emailAndPassword.customPasswordValidator | (password: string) => MaybePromise<string \| void> | undefined | Custom async/sync password policy hook; return an error string to reject or undefined/void to accept. |
| emailAndPassword.passwordMaxAge | DurationInput (e.g. "90d") | undefined | Optional maximum password age before requiring rotation. |
| emailAndPassword.autoSignInAfterSignUp | boolean | true (when requireEmailVerification is false) | Controls whether signUp() immediately issues an active session cookie. |
| session.hashVerifier | boolean | true | Stores only SHA-256 token verifiers in database storage so raw session tokens are never persisted. |
| cookie.partitioned | boolean | false | Appends the CHIPS Partitioned attribute to session cookies for cross-site embedded contexts. |
| rateLimit.store | RateLimitStore | new MemoryRateLimitStore() | Pluggable rate-limit and brute-force counter backend (use createRedisRateLimitStore from @sea-auth/redis in multi-node clusters). |
| rateLimit.lockout | Partial<LockoutPolicy> ({ maxAttempts?, windowSeconds?, lockoutSeconds? }) | { maxAttempts: 5, windowSeconds: 900, lockoutSeconds: 900 } | Per-(email, ip) brute-force account cooldown thresholds. |
| security.csrfProtection | boolean | true | Enforces CSRF / Sec-Fetch-Site and custom header verification on mutating requests. |
| security.checkOrigin | boolean | true | Validates request Origin header against trustedOrigins on mutating requests. |
| security.timingMitigation | boolean | true | Performs dummy Argon2id verification when an email is not found to prevent timing enumeration. |
| logger | SeaAuthLogger ({ debug, info, warn, error }) | NOOP_LOGGER | Structured logger hook receiving lifecycle, plugin, and listener diagnostic events. |
| defineConfig / resolveConfig / redactConfig | Helper functions | Exported from "sea-auth" | Type-checks config, resolves defaults, or produces a secret-redacted RedactedSeaAuthConfig snapshot. |
| parseDurationToSeconds(input, bounds?) | (DurationInput, ParseDurationBounds?) => number | Max 365d (MAX_DURATION_SECONDS) | Parses duration strings ("15m", "24h", "7d", "30d") or numbers into validated seconds. |

```ts
// File: src/lib/advanced-auth-config.ts (Custom Password Validator, Hasher & Redis Rate Limit Store)
import {
  SeaAuth,
  defineConfig,
  createArgon2idHasher,
  OWASP_ARGON2ID_DEFAULTS,
  parseDurationToSeconds,
  type PasswordHasher,
  type SeaAuthLogger,
} from 'sea-auth';
import { createRedisRateLimitStore } from '@sea-auth/redis';

const customHasher: PasswordHasher = createArgon2idHasher({
  ...OWASP_ARGON2ID_DEFAULTS,
  memoryCost: 32768, // 32 MiB
  timeCost: 3,
});

const structuredLogger: SeaAuthLogger = {
  debug: (msg, meta) => console.debug('[sea-auth]', msg, meta),
  info: (msg, meta) => console.info('[sea-auth]', msg, meta),
  warn: (msg, meta) => console.warn('[sea-auth]', msg, meta),
  error: (msg, meta) => console.error('[sea-auth]', msg, meta),
};

export const auth = SeaAuth(
  defineConfig({
    secret: process.env.SEA_AUTH_SECRET,
    trustedOrigins: ['https://app.example.com'],
    password: {
      hasher: customHasher,
      rehashOnSignIn: true,
    },
    emailAndPassword: {
      minPasswordLength: 12,
      customPasswordValidator: async (password) => {
        if (password.toLowerCase().includes('companyname')) {
          return 'Password must not contain the organization name.';
        }
      },
    },
    rateLimit: {
      enabled: true,
      window: '1m',
      maxRequests: 60,
      store: createRedisRateLimitStore({ client: redisClient }),
      lockout: {
        maxAttempts: 5,
        windowSeconds: parseDurationToSeconds('15m'),
        lockoutSeconds: parseDurationToSeconds('15m'),
      },
    },
    security: {
      csrfProtection: true,
      checkOrigin: true,
      timingMitigation: true,
    },
    logger: structuredLogger,
  })
);
```

## @sea-auth/http & Official Framework Integration Exports

All 10 official framework integrations build upon @sea-auth/http and accept AuthHandlerOptions ({ basePath?: string, trustProxy?: boolean, onError?: (error, request) => void }).

| Package | Exported Handlers & Middleware | Session / Context Resolvers & Route Guards |
| --- | --- | --- |
| @sea-auth/http | createAuthHandler(auth, options?), createNodeAuthHandler(auth, options?) | resolveRequestAuth(auth, request, options?), extractClientIp(request, trustProxy?), isAuthBasePath(pathname, basePath), appendSetCookieToResponse(res, cookie), applyAuthSecurityHeaders(headers), toWebRequest(req), writeWebResponse(res, webRes) |
| @sea-auth/seakit | createSeaAuthHandle(auth, options?), createSeaAuthEndpoint(auth, options?) | requireSession(event, options?), requirePermission(event, engine, check, options?) |
| @sea-auth/sveltekit | createSvelteKitHandle(auth, options?), createSvelteKitAuthEndpoint(auth, options?) | requireSvelteKitSession(event, options?) |
| @sea-auth/nextjs | createNextRouteHandler(auth, options?) | getServerSession(auth, headersSource), requireServerSession(auth, headersSource, options?), hasSessionCookie(request, cookieName?) |
| @sea-auth/nuxt | createNuxtAuthHandler(auth, options?), createNuxtAuthMiddleware(auth, options?) | getNuxtSession(event), requireNuxtSession(event, options?) |
| @sea-auth/hono | createHonoAuthMiddleware(auth, options?), createHonoAuthHandler(auth, options?) | requireHonoAuth(options?) |
| @sea-auth/elysia | createElysiaAuthPlugin(auth, options?), createElysiaAuthDerive(auth, options?), createElysiaAuthHandler(auth, options?) | requireElysiaAuth(options?) |
| @sea-auth/express | createExpressAuthMiddleware(auth, options?), createExpressAuthHandler(auth, options?) | requireExpressAuth(options?) |
| @sea-auth/fastify | createFastifyAuthPlugin(auth, options?) | requireFastifyAuth(options?) |
| @sea-auth/forge-fr | createForgeAuthPlugin(auth, options?), createForgeAuthMiddleware(auth, options?), createForgeAuthHandler(auth, options?), mountForgeAuth(app, auth, options?), forgeAuth, createForgeSeaAuthStrategy(auth, options?) | getSeaAuth(ctx), getSeaUser(ctx), getSeaSession(ctx), getForgeIdentity(ctx), requireSeaAuth(ctx), requireForgeAuth(options?), requireForgeGuest(options?), requireForgeRoles(roles, options?), requireForgeRole, requireForgePermissions(perms, options?), requireForgePermission, SeaAuthContextKey, SeaAuthUserKey, SeaAuthSessionKey, ForgeAuthIdentityKey, SeaAuthForgeTokens |
| @sea-auth/zee | createZeeAuthPlugin(auth, options?), zeeSeaAuth, zeeAuth, createZeeAuthDerive(auth, options?), createZeeAuthHandler(auth, options?) | resolveZeeAuth(auth, ctx, options?), getZeeAuth(ctx), getZeeUser(ctx), getZeeSession(ctx), enrichZeeUser(user), requireZeeAuth(options?), requireZeeGuest(options?), requireZeeRoles(roles, options?), requireZeeRole, requireZeePermissions(perms, options?), requireZeePermission |

```ts
// File: src/server/custom-http-bridge.ts (Using @sea-auth/http Primitives & AuthHandlerOptions)
import { createServer } from 'node:http';
import {
  createAuthHandler,
  createNodeAuthHandler,
  resolveRequestAuth,
  appendSetCookieToResponse,
  type AuthHandlerOptions,
} from '@sea-auth/http';
import { auth } from './auth';

const handlerOptions: AuthHandlerOptions = {
  basePath: '/api/auth',
  trustProxy: true,
  onError: (error, request) => {
    console.error('[auth-handler-error]', request.method, request.url, error);
  },
};

// 1. Web Standard Fetch handler (Cloudflare Workers, Bun, Deno, Edge)
export const webFetchHandler = createAuthHandler(auth, handlerOptions);

// 2. Manual session resolution in custom Fetch middleware
export async function customFetchMiddleware(request: Request): Promise<Response> {
  const resolved = await resolveRequestAuth(auth, request, handlerOptions);
  if (!resolved.user) {
    return Response.json({ error: 'Unauthorized' }, { status: 401 });
  }
  const response = Response.json({ userId: resolved.user.id });
  return resolved.setCookie
    ? appendSetCookieToResponse(response, resolved.setCookie)
    : response;
}

// 3. Node.js http.IncomingMessage / http.ServerResponse bridge
const nodeAuthHandler = createNodeAuthHandler(auth, handlerOptions);
export const nodeServer = createServer(async (req, res) => {
  if (req.url?.startsWith('/api/auth')) {
    await nodeAuthHandler(req, res);
    return;
  }
  res.writeHead(200, { 'content-type': 'application/json' });
  res.end(JSON.stringify({ ok: true }));
});
```

## Framework Error & Redirect Classes Reference

Route guards in each framework adapter throw typed HTTP error or redirect classes when a session is missing, a guest-only route is accessed by an authenticated user, or an RBAC role/permission check fails.

| Package | Class / Utility | Properties & Methods | When Thrown / Usage |
| --- | --- | --- | --- |
| sea-auth | SeaAuthError (and subclasses SeaAuthAuthenticationError, SeaAuthAuthorizationError, SeaAuthValidationError, SeaAuthSecurityError, SeaAuthConfigError, SeaAuthPluginError, SeaAuthDatabaseError) | code: SeaAuthErrorCode, status: number, category: SeaAuthErrorCategory, publicMessage: string, toPublicJSON(): PublicErrorPayload | Thrown by core engine operations; inspect safely with isSeaAuthError(err) or normalize unknown errors via toSeaAuthError(err). |
| @sea-auth/seakit | SeakitAuthHttpError / SeakitAuthRedirect | status: number, body: { message, code } / status: 301\|302\|303\|307\|308, location: string | Thrown by requireSession() and requirePermission() in Seakit loaders/actions. |
| @sea-auth/sveltekit | SvelteKitAuthHttpError / SvelteKitAuthRedirect | status: number, body: { message, code } / status: 302\|303\|307, location: string | Thrown by requireSvelteKitSession() when unauthenticated or when redirectTo is configured. |
| @sea-auth/nextjs | NextAuthUnauthorizedError / NextAuthRedirectError | status: 401, code: "AUTH_SESSION_NOT_FOUND" / status: 307, location: string | Thrown by requireServerSession() in Next.js App Router Server Components or Server Actions. |
| @sea-auth/nuxt | NuxtAuthHttpError / NuxtAuthRedirectError | statusCode: number, statusMessage: string, data: { code } / statusCode: 302, location: string | Thrown by requireNuxtSession() in Nuxt Nitro / H3 event handlers. |
| @sea-auth/forge-fr | ForgeAuthError / ForgeUnauthorizedError / ForgeForbiddenError | status: number, code: string, headers?: Record<string, string>, toResponse(): Response | Thrown by requireSeaAuth(), requireForgeAuth(), requireForgeGuest(), requireForgeRoles(), and requireForgePermissions(). |
| @sea-auth/zee | ZeeAuthError / ZeeUnauthorizedError / ZeeForbiddenError | status: number, code: string, headers?: Record<string, string>, toResponse(): Response | Thrown by requireZeeAuth(), requireZeeGuest(), requireZeeRoles(), and requireZeePermissions(). |

```ts
// File: src/server/error-handling.ts (Handling Core & Framework Auth Errors)
import { isSeaAuthError, toSeaAuthError, ERROR_CATALOG } from 'sea-auth';
import { ForgeAuthError } from '@sea-auth/forge-fr';
import { ZeeAuthError } from '@sea-auth/zee';

export function toSafeAuthResponse(err: unknown): Response {
  // 1. ForgeJS / Zee guard errors carry built-in Web Standard Response serializers
  if (err instanceof ForgeAuthError || err instanceof ZeeAuthError) {
    return err.toResponse();
  }

  // 2. Core SeaAuthError instances expose OWASP-safe public payloads
  if (isSeaAuthError(err)) {
    const descriptor = ERROR_CATALOG[err.code];
    return Response.json(err.toPublicJSON(), {
      status: descriptor.status,
    });
  }

  // 3. Normalize unexpected exceptions without leaking stack traces
  const fallback = toSeaAuthError(err);
  return Response.json(fallback.toPublicJSON(), {
    status: fallback.status,
  });
}
```

## Common SeaAuthError Codes

| Code | HTTP Status | Meaning |
| --- | --- | --- |
| AUTH_INVALID_CREDENTIALS | 401 | Email or password verification failed. |
| AUTH_SESSION_NOT_FOUND | 401 | No active verified session found on request. |
| AUTH_SESSION_EXPIRED / AUTH_SESSION_REVOKED | 401 | Session exceeded sliding/absolute lifetime or was explicitly revoked. |
| AUTH_EMAIL_ALREADY_EXISTS / AUTH_EMAIL_NOT_VERIFIED | 409 / 403 | Duplicate registration attempt or sign-in before required email verification. |
| AUTH_TOKEN_INVALID / AUTH_TOKEN_EXPIRED / AUTH_TOKEN_REPLAYED | 400 / 401 | Verification, reset, TOTP, or WebAuthn token invalid, expired, or replayed. |
| AUTHZ_FORBIDDEN / AUTHZ_INSUFFICIENT_PERMISSION / AUTHZ_TENANT_MISMATCH | 403 | Authenticated user lacks required RBAC role, permission, or organization membership. |
| VALIDATION_FAILED / VALIDATION_INVALID_EMAIL / VALIDATION_WEAK_PASSWORD | 400 | Malformed JSON, invalid email format, or password failed policy/custom validator. |
| SECURITY_ORIGIN_NOT_TRUSTED / SECURITY_CSRF_FAILED | 403 | Mutating request Origin not in trustedOrigins or invalid OAuth/WebAuthn state. |
| SECURITY_OPEN_REDIRECT_BLOCKED | 400 | Redirect target outside trustedOrigins. |
| SECURITY_RATE_LIMITED / SECURITY_ACCOUNT_LOCKED | 429 / 423 | Request rate limit or per-(email, ip) brute-force lockout threshold exceeded. |
| CONFIG_INVALID / CONFIG_SECRET_REQUIRED / CONFIG_SECRET_WEAK / CONFIG_COOKIE_INVALID | 500 | Invalid Sea Auth configuration, weak secret entropy, or invalid __Host- cookie flags. |
| ENGINE_NOT_INITIALIZED / ENGINE_ALREADY_CLOSED | 503 | Operation called on an uninitialized or already closed SeaAuthEngine instance. |

## Verified Exports & Anti-Hallucination Guardrails

- ONLY import symbols that appear in the Verified Exports list or in https://sea-auth.pages.dev/api-index.json.
- NEVER use subpath imports such as "sea-auth/client", "sea-auth/react", or "sea-auth/adapters/*"; every Sea Auth package exports exclusively from its package root (".").
- NEVER mix Better Auth (`betterAuth()`, `auth.api.getSession`), NextAuth (`NextAuth()`), or Lucia (`new Lucia()`) APIs into Sea Auth code.
- For this topic, install and import directly from `sea-auth` (v0.1.0).
- Verified symbols for this page: `Argon2idPasswordHasher`, `base64ToBytes`, `BruteForceGuard`, `bytesToBase64`, `bytesToBase64Url`, `constantTimeEqual`, `CoreAuthService`, `createArgon2idHasher`, `createEventBus`, `createMemoryAdapter`, `defineConfig`, `definePlugin` (+49 more in /api-index.json).

### Verified Runtime Exports from `sea-auth@0.1.0` (extracted from `.d.ts`)

| Symbol | Kind | Signature |
| --- | --- | --- |
| `Argon2idPasswordHasher` | `class` | `class Argon2idPasswordHasher implements PasswordHasher` |
| `base64ToBytes` | `function` | `function base64ToBytes(input: string): Uint8Array` |
| `BruteForceGuard` | `class` | `class BruteForceGuard` |
| `bytesToBase64` | `function` | `function bytesToBase64(bytes: Uint8Array, pad?: boolean): string` |
| `bytesToBase64Url` | `function` | `function bytesToBase64Url(bytes: Uint8Array): string` |
| `constantTimeEqual` | `function` | `function constantTimeEqual(a: string \| Uint8Array, b: string \| Uint8Array): boolean` |
| `CoreAuthService` | `class` | `class CoreAuthService` |
| `createArgon2idHasher` | `function` | `function createArgon2idHasher(params?: Partial<Argon2idParams>): Argon2idPasswordHasher` |
| `createEventBus` | `function` | `function createEventBus(options?: EventBusOptions): SeaAuthEventBus` |
| `createMemoryAdapter` | `function` | `function createMemoryAdapter(): CoreDatabaseAdapter` |
| `defineConfig` | `function` | `function defineConfig<const TPlugins extends readonly AnySeaAuthPlugin[] = readonly AnySeaAuthPlugin[]>(config: SeaAuthConfig<TPlugins>): SeaAuthConfig<TPlugins>` |
| `definePlugin` | `function` | `function definePlugin<const TId extends string, TOptions = undefined, TExtension extends Record<string, unknown> = Record<string, unknown>>(plugin: SeaAuthPlugin<TId, TOptions, TExtension>): SeaAuthPlugin<TId, TOptions,…` |
| `ERROR_CATALOG` | `const` | `const ERROR_CATALOG: Readonly<Record<SeaAuthErrorCode, ErrorDescriptor>>` |
| `extractSessionToken` | `function` | `function extractSessionToken(headers: HeadersInput \| undefined, cookieName: string, allowBearerToken?: boolean): string \| undefined` |
| `generateCsrfToken` | `function` | `function generateCsrfToken(): string` |
| `generateId` | `function` | `function generateId(prefix?: string): string` |
| `generateRandomBytes` | `function` | `function generateRandomBytes(length: number): Uint8Array` |
| `generateSecureToken` | `function` | `function generateSecureToken(byteLength?: number): string` |
| `hashTokenVerifier` | `function` | `function hashTokenVerifier(rawToken: string): string` |
| `isCoreDatabaseAdapter` | `function` | `function isCoreDatabaseAdapter(adapter: DatabaseAdapterContract \| undefined): adapter is CoreDatabaseAdapter` |
| `isSeaAuthError` | `function` | `function isSeaAuthError(value: unknown): value is SeaAuthError` |
| `MAX_DURATION_SECONDS` | `const` | `const MAX_DURATION_SECONDS: number` |
| `MemoryRateLimitStore` | `class` | `class MemoryRateLimitStore implements RateLimitStore` |
| `MIN_SECRET_LENGTH` | `unknown` | `export MIN_SECRET_LENGTH` |
| `normalizeAndValidateEmail` | `function` | `function normalizeAndValidateEmail(rawEmail: string): string` |
| `normalizeName` | `function` | `function normalizeName(rawName: string \| null \| undefined): string \| null` |
| `OWASP_ARGON2ID_DEFAULTS` | `const` | `const OWASP_ARGON2ID_DEFAULTS: Readonly<{ memoryCost: 19456; timeCost: 2; parallelism: 1; hashLength: 32; }>` |
| `OWASP_ARGON2ID_MINIMUMS` | `const` | `const OWASP_ARGON2ID_MINIMUMS: Readonly<{ memoryCost: 12288; timeCost: 2; parallelism: 1; hashLength: 32; }>` |
| `parseCookies` | `function` | `function parseCookies(cookieHeader: string \| null \| undefined): Readonly<Record<string, string>>` |
| `parseDeviceInfo` | `function` | `function parseDeviceInfo(userAgent: string \| null \| undefined): DeviceInfo \| null` |
| `parseDurationToSeconds` | `function` | `function parseDurationToSeconds(input: DurationInput, bounds: ParseDurationBounds): number` |
| `parseSemver` | `function` | `function parseSemver(version: string): ParsedSemver \| null` |
| … | … | 29 more exports in https://sea-auth.pages.dev/api-index.json |
