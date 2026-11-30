# Sea Auth Framework Adapter Contract (`SEA_AUTH_FRAMEWORK_ADAPTER_CONTRACT.md`)

**Version**: `0.1.0`  
**Applies To**: `@sea-auth/http`, `@sea-auth/seakit`, `@sea-auth/hono`, `@sea-auth/express`, `@sea-auth/fastify`, `@sea-auth/elysia`, `@sea-auth/nextjs`, `@sea-auth/nuxt`, `@sea-auth/sveltekit`, `@sea-auth/forge-fr`, `@sea-auth/zee`

---

## 1. Division of Responsibilities

### Sea Auth Core (`sea-auth`) & HTTP Bridge (`@sea-auth/http`)
- Owns all cryptographic operations (OWASP Argon2id password hashing, SHA-256 session token verifiers, constant-time comparisons).
- Owns user lifecycle (`signUp`, `signIn`, `signOut`, `getSession`, `getUser`, `refreshSession`, `listSessions`, `revokeSession`, `revokeAllSessions`, password reset, email verification, account updates/deletion).
- Owns cookie serialization (`serializeSessionCookie`, `serializeClearCookie`), CSRF / Origin verification (`validateRequestOrigin`, `verifyCsrfToken`), open-redirect validation (`validateRedirectUrl`), and sliding-window brute-force rate limiting.
- Owns plugin route dispatching (OAuth, Magic Link, OTP, Two-Factor TOTP, Passkeys, RBAC).

### Framework Adapters (`@sea-auth/forge-fr`, `@sea-auth/zee`, etc.)
- Must remain **thin, zero-duplication bridges** over `sea-auth` and `@sea-auth/http`.
- Must never re-implement password hashing, token generation, session storage, or database connections.
- Must translate the target framework's request context into Web Standard `Request` / `Headers`, invoke `createAuthHandler()` or `resolveRequestAuth()`, attach the resolved `{ auth, user, session }` to the framework's request-scoped context, and forward any `Set-Cookie` header back onto the framework's response.

---

## 2. Standard Request Lifecycle Contract

1. **Lazy or Lifecycle Initialization**:
   - If the framework exposes startup/shutdown hooks (ForgeJS `onReady`/`onShutdown`, Zee `onStart`/`onStop`), the adapter hooks `await auth.init()` and `await auth.destroy()`.
   - If a request arrives while `auth.state === 'created'`, `resolveRequestAuth()` and `createAuthHandler()` automatically await `auth.init()` idempotently.
2. **Single-Resolution Per Request**:
   - Resolving a session from request headers (`resolveRequestAuth`) must execute **at most once per HTTP request**.
   - Subsequent calls to `getSeaAuth(ctx)`, `getSeaUser(ctx)`, `getSeaSession(ctx)`, or route guards within the same request must reuse the cached request-scoped resolution result (`WeakMap<Request | object, Promise<ResolvedRequestAuth>>`).
3. **Sliding Session Cookie Propagation**:
   - When `resolveRequestAuth()` returns `refreshed: true` with a `setCookie` string, the adapter must append that `Set-Cookie` header to the outgoing response without clobbering existing cookies.
4. **Authentication vs. Authorization Separation**:
   - **Unauthenticated (`401 Unauthorized`)**: Returned when no valid session/user is present on a protected route (or `302 Found` redirect when `redirectTo` is configured and passes `validateRedirectUrl(redirectTo, auth.config.trustedOrigins)`).
   - **Forbidden (`403 Forbidden`)**: Returned when an authenticated user lacks a required role, permission, or policy verdict—never `401`.
   - **Guest-Only (`403 Forbidden` or `302 Found`)**: Returned when an already-authenticated user accesses a guest-only route (e.g., `/login` page guard).

---

## 3. Error & Security Contract

- All authentication endpoints return `Cache-Control: no-store, no-cache, must-revalidate`, `Pragma: no-cache`, `X-Content-Type-Options: nosniff`, and `Vary: Cookie, Origin`.
- Sanitized error payloads follow Sea Auth's public error envelope:
  ```json
  {
    "error": {
      "code": "AUTH_UNAUTHORIZED",
      "message": "Authentication is required."
    }
  }
  ```
- Framework-native error classes (`ForgeError` / `UnauthorizedError` in ForgeJS, `ZeeError` / `UnauthorizedError` in Zee) may also be thrown when the developer configures `throwError: true` or uses framework-native exception pipelines.
