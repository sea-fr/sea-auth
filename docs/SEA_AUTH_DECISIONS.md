# Sea Auth — Architecture Decision Records (ADRs)

---

## ADR-001: Zero-Dependency Core Engine (`sea-auth`)
- **Status**: Accepted
- **Context**: Authentication libraries frequently bloat server bundles and fail on non-Node runtimes (Bun, Cloudflare Workers, Edge) due to heavy transitive dependencies.
- **Decision**: `packages/core` (`sea-auth`) has zero third-party runtime dependencies and targets ES2022 + Web Standard APIs. Native bindings (e.g., Argon2 native modules, database drivers) are injected through adapter/hasher interfaces or isolated packages.
- **Consequences**: Minimal cold-start latency, deterministic tree-shaking (`sideEffects: false`), and portable execution across Node.js, Bun, and Web Standard runtimes.

---

## ADR-002: Server-Side Sessions with Hashed Verifiers as Default
- **Status**: Accepted
- **Context**: Stateless JWTs cannot be immediately revoked on logout, password change, or compromise without introducing a server-side revocation store.
- **Decision**: Default web authentication uses opaque CSPRNG session tokens (>= 256 bits) in `HttpOnly` cookies, while storing only the cryptographic hash (SHA-256) of the session verifier in the database/Redis store.
- **Consequences**: Instant single-session and all-session revocation, immunity to database-read session hijacking, and native support for device tracking and session rotation.

---

## ADR-003: Argon2id as Default Password Hashing Algorithm
- **Status**: Accepted
- **Context**: Legacy hashers (MD5/SHA/PBKDF2 with low iterations) are vulnerable to GPU/ASIC cracking.
- **Decision**: Standardize on Argon2id with OWASP-compliant default parameters (`memoryCost: 19456` KiB, `timeCost: 2`, `parallelism: 1`, `hashLength: 32`) and reject configuration downgrades below safe floors. Support transparent rehash on sign-in when parameters are strengthened.
- **Consequences**: Strong memory-hard resistance against offline cracking while keeping configuration explicit and auditable.

---

## ADR-004: Strict TypeScript Compiler Posture
- **Status**: Accepted
- **Context**: Optional property ambiguity and unchecked index accesses are a common source of authentication bypass and runtime `TypeError` bugs.
- **Decision**: Enable `strict: true`, `exactOptionalPropertyTypes: true`, `noUncheckedIndexedAccess: true`, `noImplicitOverride: true`, `noFallthroughCasesInSwitch: true`, and `verbatimModuleSyntax: true` across all packages via `tsconfig.base.json`.
- **Consequences**: Higher compile-time rigor; eliminates entire classes of undefined-access bugs in security-critical paths.

---

## ADR-005: Deterministic Topological Plugin DAG & Error Isolation
- **Status**: Accepted
- **Context**: Ad-hoc plugin arrays cause subtle ordering bugs, circular dependency hangs, route hijacking, and cascading crashes when a non-critical telemetry plugin throws.
- **Decision**: `PluginManager` resolves plugin initialization order via Kahn's topological sort, rejects cycles with explicit cycle paths, checks `conflicts` and semver `coreVersion`, rejects `(method, path)` route collisions, isolates runtime hook errors via `plugin:error`, and runs `onDestroy` in strict LIFO reverse order.
- **Consequences**: Predictable boot/teardown lifecycle and strong isolation boundaries between core and third-party plugins.

---

## ADR-006: Native Seakit Integration Without Fictional Framework APIs
- **Status**: Accepted (based on direct audit of `github.com/budhijokos/sea`)
- **Context**: Master rules strictly forbid inventing Sea Framework (Seakit) APIs or coupling server auth to frontend DOM packages.
- **Decision**: Direct inspection of `budhijokos/sea` confirmed that `@sea/kit` and `@sea/server/kit` expose `RequestEvent`, `Cookies`, `AppLocals`, `Handle`, `sequence()`, `ServerHooks`, `ServerRouteModule`, and control-flow helpers (`error`, `redirect`, `fail`, `json`, `text`), and do **not** expose a global plugin container. `@sea-auth/seakit` (Phase 4) will integrate natively via `Handle` + `sequence()`, `AppLocals` augmentation, `ServerRouteModule` endpoint factories, and loader/action guards—with zero dependency on `@sea/dom` or `@sea/compiler`.
- **Consequences**: 100% authentic compatibility with Seakit's real architecture and SSR/streaming pipeline.

---

## ADR-007: Secret-Safe Public Errors and Redacted Diagnostics
- **Status**: Accepted
- **Context**: Unhandled error serialization and diagnostic CLI commands frequently leak secrets, database details, or account existence signals.
- **Decision**: `SeaAuthError.toPublicJSON()` strips internal `details`, `cause`, and stack traces, returning only stable error codes and safe public messages. `redactConfig()` and `engine.getDiagnostics()` permanently mask secrets (`"[REDACTED]"`) while preserving non-sensitive health flags.
- **Consequences**: Prevents accidental credential disclosure in logs, HTTP responses, and `sea-auth doctor` / `sea-auth info`.

---

## ADR-008: Standalone Authorization Module (`@sea-auth/rbac`)
- **Status**: Accepted
- **Context**: Teams may want type-safe RBAC, multi-tenant organization roles, and policy evaluation even if they bring an existing identity provider.
- **Decision**: Build authorization in Phase 6 as an independent package (`@sea-auth/rbac`) with zero mandatory coupling to `sea-auth`'s session engine, plus an optional thin plugin wrapper for automatic integration with Sea Auth contexts.
- **Consequences**: Maximum composability and clean separation of Authentication (Who are you?) from Authorization (What may you do?).

---

## ADR-009: No Empty Stub Packages in Phase 1
- **Status**: Accepted
- **Context**: Creating 20+ empty placeholder directories clutters the workspace and risks violating the rule against empty packages or placeholder claims.
- **Decision**: `pnpm-workspace.yaml` declares the full planned workspace globs, while Phase 1 materializes only `packages/core` (`sea-auth`) with complete implementation and unit tests. Additional packages are introduced in their respective roadmap phases.
- **Consequences**: Every package present in the repository at any commit is real, buildable, type-checked, and tested.
