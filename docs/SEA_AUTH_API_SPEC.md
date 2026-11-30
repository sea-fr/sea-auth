# Sea Auth — API Specification

> **Package**: `sea-auth` (`packages/core`)  
> **Implementation Status**: Sections 1–5 are implemented and tested in Phase 1. Section 6 specifies the locked Phase 2–7 surface contracts so downstream phases remain 100% consistent.

---

## 1. Entry Point & Configuration (Implemented — Phase 1)

### `SeaAuth(config)`
Creates an isolated `SeaAuthEngine` instance with validated, frozen configuration and plugin orchestration.

```ts
import { SeaAuth, defineConfig } from 'sea-auth';

const auth = SeaAuth({
  appName: 'Acme Cloud',
  basePath: '/api/auth',
  secret: process.env.SEA_AUTH_SECRET,
  trustedOrigins: ['https://app.acme.com'],
  emailAndPassword: {
    enabled: true,
    minPasswordLength: 12,
    requireEmailVerification: true,
  },
  session: {
    expiresIn: '7d',
    updateAge: '1d',
    absoluteMaxAge: '30d',
  },
  plugins: [/* SeaAuthPlugin[] */],
});

await auth.init();
```

### `resolveConfig(config)` & `redactConfig(resolved)`
- `resolveConfig(input)` parses duration strings (`"30s"`, `"15m"`, `"24h"`, `"7d"`, or finite positive integer seconds), enforces security invariants, normalizes `basePath` and `trustedOrigins`, and deeply freezes the resulting `ResolvedSeaAuthConfig`.
- `redactConfig(resolved)` produces a safe, serializable diagnostics view where `secret` is replaced with `"[REDACTED]"` along with non-sensitive metadata (`configured: boolean`, `entropySufficient: boolean`).

---

## 2. Engine Lifecycle API (Implemented — Phase 1)

```ts
export type EngineState = 'created' | 'initializing' | 'ready' | 'shutting_down' | 'closed';

export interface SeaAuthEngine<TPlugins extends readonly AnySeaAuthPlugin[] = readonly []> {
  readonly version: string;
  readonly state: EngineState;
  readonly config: DeepReadonly<ResolvedSeaAuthConfig>;
  readonly events: SeaAuthEventBus;
  readonly plugins: PluginManager;

  init(): Promise<void>;
  destroy(): Promise<void>;
  getRoutes(): readonly RegisteredPluginRoute[];
  matchRoute(method: HttpMethod, pathname: string): RegisteredPluginRoute | undefined;
  getExtension<T = unknown>(pluginId: string): T | undefined;
  getDiagnostics(): SeaAuthDiagnostics;
}
```

### Guarantees
- `init()` is idempotent when already `ready` and deduplicates concurrent `init()` calls via a shared initialization promise.
- `destroy()` executes plugin `onDestroy` hooks in strict reverse topological order (LIFO), catching individual teardown failures so every plugin gets cleaned up.
- `getDiagnostics()` NEVER exposes `secret`, passwords, tokens, or stack traces.

---

## 3. Error System API (Implemented — Phase 1)

### Error Hierarchy
- `SeaAuthError` (base class)
  - `SeaAuthConfigError` (configuration & bootstrap failures)
  - `SeaAuthPluginError` (registration, dependency, semver, route collision, hook errors)
  - `SeaAuthValidationError` (input & schema validation failures)
  - `SeaAuthSecurityError` (CSRF, origin mismatch, rate limit, replay, open redirect)
  - `SeaAuthAuthenticationError` (invalid credentials, expired/revoked session, unverified email)
  - `SeaAuthAuthorizationError` (insufficient role/permission/tenant boundary)
  - `SeaAuthDatabaseError` (adapter errors, unique constraints, transaction failures)

### Safe Public Serialization
```ts
error.toPublicJSON();
// => { error: { code: "AUTH_INVALID_CREDENTIALS", message: "Invalid email or password." } }
```
Internal `details`, `cause`, and `stack` are intentionally excluded from `toPublicJSON()` to prevent information disclosure (OWASP ASVS V7.4).

---

## 4. Event Bus API (Implemented — Phase 1)

```ts
const unsubscribe = auth.events.on('plugin:init', async (payload) => {
  // Strictly typed payload: { pluginId: string; durationMs: number; timestamp: number }
});

auth.events.once('auth:ready', ({ pluginCount }) => { ... });
await auth.events.emit('auth:init', { timestamp: Date.now() });
unsubscribe();
```

### Type Augmentation
Plugins extend events without modifying Core via TypeScript declaration merging:
```ts
declare module 'sea-auth' {
  interface SeaAuthCustomEvents {
    'oauth:callback_verified': { provider: string; subject: string };
  }
}
```

---

## 5. Plugin Architecture API (Implemented — Phase 1)

```ts
export interface SeaAuthPlugin<
  TId extends string = string,
  TOptions = unknown,
  TExtension = Record<string, unknown>,
> {
  readonly id: TId;
  readonly version: string;
  readonly coreVersion?: string; // e.g., "^0.1.0" or ">=0.1.0 <1.0.0"
  readonly dependencies?: readonly string[];
  readonly conflicts?: readonly string[];
  readonly options?: TOptions;
  readonly routes?: readonly PluginRouteDefinition[];
  readonly validateConfig?: (options: TOptions, config: DeepReadonly<ResolvedSeaAuthConfig>) => void;
  readonly extend?: (ctx: PluginContext) => TExtension;
  readonly hooks?: PluginLifecycleHooks;
}
```

### Plugin Guarantees
1. Duplicate `id` throws `PLUGIN_ALREADY_REGISTERED`.
2. Missing `dependencies` throws `PLUGIN_MISSING_DEPENDENCY`.
3. Circular `dependencies` throws `PLUGIN_CIRCULAR_DEPENDENCY` with the exact cycle chain.
4. Incompatible `conflicts` throws `PLUGIN_CONFLICT`.
5. Incompatible `coreVersion` throws `PLUGIN_INCOMPATIBLE_CORE`.
6. Conflicting `(method, path)` routes throw `PLUGIN_ROUTE_COLLISION`.
7. Runtime hook failures (`onRequest`, `onBeforeAction`, `onAfterAction`, `onError`) are isolated and emitted on `plugin:error` without crashing unrelated plugins.

---

## 6. Core Authentication API (Implemented — Phase 2)

```ts
import { SeaAuth, createMemoryAdapter } from 'sea-auth';

const auth = SeaAuth({
  database: createMemoryAdapter(), // Replace with Phase 3 SQL/NoSQL adapter in production
  trustedOrigins: ['https://app.example.com'],
  emailAndPassword: { enabled: true, minPasswordLength: 10 },
  session: { expiresIn: '7d', updateAge: '1d', absoluteMaxAge: '30d' },
});

await auth.init();
```

- `auth.signUp({ name?, email, password, metadata?, redirectTo?, headers?, ipAddress?, userAgent? })`
- `auth.signIn({ email, password, headers?, ipAddress?, userAgent? })`
- `auth.signOut({ headers?, sessionToken? })`
- `auth.getSession({ headers?, sessionToken?, ipAddress?, userAgent? })`
- `auth.getUser({ headers?, sessionToken? })`
- `auth.refreshSession({ headers?, sessionToken?, rotateToken? })`
- `auth.listSessions({ headers?, sessionToken? })`
- `auth.revokeSession({ headers?, sessionToken?, sessionId })`
- `auth.revokeAllSessions({ headers?, sessionToken?, exceptCurrent? })`
- `auth.changePassword({ headers?, sessionToken?, currentPassword, newPassword, revokeOtherSessions? })`
- `auth.requestPasswordReset({ email, redirectTo?, ipAddress?, headers? })`
- `auth.resetPassword({ token, newPassword })`
- `auth.requestEmailVerification({ headers?, sessionToken?, email?, redirectTo? })`
- `auth.verifyEmail({ token })`
- `auth.updateAccount({ headers?, sessionToken?, name?, metadata? })`
- `auth.deleteAccount({ headers?, sessionToken?, currentPassword })`

---

## 7. Database Adapters & Migrations API (Implemented — Phase 3)

### Shared Schema & Migration Engine (`@sea-auth/adapters`)
- `CORE_TABLES` — canonical dialect-neutral table definitions (`users`, `sessions`, `verificationTokens`).
- `assertSafeSqlIdentifier(identifier, context)` & `resolveTableNames({ tablePrefix?, tableNames? })` — blocks SQL identifier injection before any DDL or query interpolation.
- `generateCoreSqlMigrations(dialect, options?)` — produces ordered `up` and `down` SQL DDL migrations for `'postgres'`, `'sqlite'`, and `'mysql'`.
- `SqlMigrationRunner` — tracks applied versions in `sea_auth_migrations` with idempotent `up()`, `down(steps)`, and `status()`.

### Official Adapters
- `createSqliteAdapter(db, { tablePrefix?, tableNames?, enableForeignKeys?, autoMigrate? })` (`@sea-auth/sqlite`)
- `createPostgresAdapter(pool, { tablePrefix?, tableNames?, autoMigrate? })` (`@sea-auth/postgres`)
- `createMySqlAdapter(pool, { tablePrefix?, tableNames?, autoMigrate? })` (`@sea-auth/mysql`)
- `createMongoAdapter(db, { tablePrefix?, tableNames?, startSession?, ensureIndexesOnConnect? })` (`@sea-auth/mongodb`)
- `createRedisSessionRepository(redis, { keyPrefix? })`, `createRedisRateLimitStore(redis, { keyPrefix? })`, `createHybridRedisAdapter(primary, redis, { keyPrefix? })` (`@sea-auth/redis`)

---

## 8. Target Surface Contracts (Scheduled for Phases 4–7)

> **Note**: The modules below are locked contracts for upcoming phases and are **not** yet implemented.

### Phase 4 — Official Framework Integrations
- `@sea-auth/hono`, `@sea-auth/express`, `@sea-auth/fastify`, `@sea-auth/elysia`, `@sea-auth/nextjs`, `@sea-auth/nuxt`, `@sea-auth/sveltekit`, `@sea-auth/seakit`.

### Phase 5–7 — Plugins, Authorization, Client SDK, CLI
- `@sea-auth/oauth`, `@sea-auth/google`, `@sea-auth/github`, `@sea-auth/microsoft`, `@sea-auth/magic-link`, `@sea-auth/email-otp`, `@sea-auth/two-factor`, `@sea-auth/passkey`
- `@sea-auth/rbac` (standalone authorization package + optional Sea Auth plugin)
- `@sea-auth/client` (Fetch-based, cookie-first, zero `localStorage` session token default)
- `@sea-auth/cli` (`sea-auth init | generate | migrate | doctor | info`)
