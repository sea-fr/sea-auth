---
title: "Changelog"
slug: "changelog"
category: "Resources"
version: "0.1.0"
canonical_url: "https://sea-auth.pages.dev/docs/changelog"
markdown_url: "https://sea-auth.pages.dev/docs/changelog.md"
topic_bundle: "https://sea-auth.pages.dev/llms-security.txt"
api_index: "https://sea-auth.pages.dev/api-index.json"
estimated_tokens: 1713
---
# Changelog

> Complete release history for the Sea Auth monorepo across Phases 1 through 13 (45 packages, 25 Edge packages, Enterprise SAML/SCIM/Admin, API keys, JWT/JWKS, Audit Logs & v1.0.0 GA Readiness).

- **Canonical URL**: https://sea-auth.pages.dev/docs/changelog
- **Markdown URL**: https://sea-auth.pages.dev/docs/changelog.md
- **Topic Bundle**: https://sea-auth.pages.dev/llms-security.txt
- **Category**: Resources

## Monorepo Feature Summary (Phases 1–13 Complete · v1.0.0 GA Ready)

Sea Auth delivers 45 workspace packages organized into 4 topological release tiers, adhering to Semantic Versioning and verified across unit/integration test suites, Public API Freeze verification, OWASP adversarial security checks, Live-DB container contracts, and Web Standard Edge bundle audits.

| Phase | Milestone | Highlights & Packages |
| --- | --- | --- |
| Phase 13 | Enterprise B2B SSO & v1.0.0 GA Readiness | `@sea-auth/saml` (Exc-C14N + XSW/XXE), `@sea-auth/scim` (RFC 7643/7644 -> RBAC), `@sea-auth/admin` (rank locks + timed impersonation), Public API Freeze & `MIGRATION_V1.md` |
| Phase 12 | Advanced API Security & Observability | `@sea-auth/api-keys`, `@sea-auth/jwt` (EdDSA/ES256 + JWKS rotation), `@sea-auth/audit` (SHA-256 hash chain, SQL/HMAC-webhook sinks, OpenTelemetry spans) |
| Phase 11 | UI Component Kits & Reactive Hooks | `@sea-auth/react`, `@sea-auth/svelte`, `@sea-auth/vue`, and `@sea-auth/ui` (WCAG AA components + headless controllers) |
| Phase 10 | Edge Runtime & Serverless DBs | 25 Edge-audited packages (`esbuild` neutral + restricted VM) plus `@sea-auth/d1`, `@sea-auth/libsql`, and `@sea-auth/upstash` |
| Phase 9 | Starter Templates & Live-DB CI | Turnkey `examples/*` starters and `.github/workflows/live-db-ci.yml` against PostgreSQL 16, MySQL 8.4, MongoDB 7, and Redis 7 |
| Phases 1–8 | Core, DBs, ORMs, Frameworks, Auth Plugins, RBAC, Client, CLI & OWASP Hardening | `sea-auth`, 5 native DB drivers, Drizzle & Prisma bridges, 10 frameworks, OAuth/OIDC + 4 social providers, Magic Link, OTP, TOTP 2FA, Passkeys, `@sea-auth/rbac`, `@sea-auth/client`, `@sea-auth/cli` |

## Phase 13 — Enterprise B2B SSO, SCIM Provisioning, Admin & v1.0.0 GA Readiness

- `@sea-auth/saml`: Added `samlPlugin` supporting Okta, Microsoft Entra ID, and Google Workspace with Web Standard strict XML parsing (anti-XXE/`<!DOCTYPE`), Exclusive XML Canonicalization (`exc-c14n#`), XSW1–XSW8 topological validation, SP-initiated `InResponseTo` CSRF binding, and assertion replay rejection.
- `@sea-auth/scim`: Added `scimPlugin` providing tenant-isolated SCIM 2.0 (`RFC 7643`/`7644`) endpoints synced with `@sea-auth/rbac` organizations and teams, SHA-256 hashed Bearer tokens (`sa_scim_*`), safe filter evaluation, and automatic session revocation on deprovisioning.
- `@sea-auth/admin`: Added `adminPlugin` for audited user administration (`ban`, `unban`, `setRole`, `revokeSessions`, `deleteUser`) and time-bounded, non-extendable impersonation (`absoluteExpiresAt`) with mandatory audit claims, rank-ceiling escalation locks, and anti-chained-impersonation guards.
- GA API Freeze & Migration Guide: Shipped `docs/MIGRATION_V1.md` and `tests/api-freeze.test.ts` validating SemVer constraints and frozen public exports across all 45 workspace packages and 25 Edge-compatible packages.

## Phase 12 — API Security & Observability

- `@sea-auth/api-keys`: Added `apiKeysPlugin` with identifiable prefixes (`sa_live_...`), one-time plaintext return, SHA-256 hashed persistence (`keyHash`), expiration, revocation, atomic rotation, per-key rate limits, HTTP routes (`/api-keys`, `/api-keys/revoke`, `/api-keys/rotate`, `/api-keys/verify`), and live `@sea-auth/rbac` least-privilege checks.
- `@sea-auth/jwt`: Added `jwtPlugin` with Web Crypto `EdDSA` (Ed25519) & `ES256` (P-256) signing, automatic key rotation with grace window, `/.well-known/jwks.json`, `/jwt/token`, `/jwt/verify`, `/jwt/rotate`, and SSRF-safe `createRemoteJwksVerifier` rejecting `alg: "none"`, HMAC confusion, and embedded `jwk`/`jku`/`x5u`/`x5c` headers.
- `@sea-auth/audit`: Added `auditPlugin` subscribing to `SeaAuthEventBus` with serialized SHA-256 hash chaining (`verifyAuditChain`), recursive secret redaction (`sanitizeAuditMetadata`), parameterized `createSqlAuditStore`, SSRF-safe HMAC-SHA256 `createWebhookAuditSink`, OpenTelemetry span hooks, and fail-closed `GET /audit/logs`.

## Phases 10–11 — Edge Runtime, Serverless DBs & UI Kits

- Phase 11 (`@sea-auth/react`, `@sea-auth/svelte`, `@sea-auth/vue`, `@sea-auth/ui`): Shipped reactive session/user/organization/permission bindings for React 19 (SSR hydration), Svelte 5 (`Readable` stores), and Vue 3/Nuxt alongside headless controllers and WCAG AA Tailwind/`unstyled` components.
- Phase 10 (`@sea-auth/d1`, `@sea-auth/libsql`, `@sea-auth/upstash`): Completed zero-Node-built-in Edge compatibility across 22 packages, adding Cloudflare D1 batch transactions, Turso/libSQL HTTP/WS/replica adapters, and Upstash Redis REST session/rate-limit stores.

## Phases 1–9 — Foundation, Ecosystem, Hardening & Starter Kits

- Phase 9: Published turnkey starter templates under `examples/` (`nextjs-drizzle-postgres`, `seakit-sqlite`, `hono-cloudflare-workers`, `express-prisma-mysql`, `forgejs-auth`, `zee-auth`), containerized Live-DB CI, and 4-tier topological publishing (`scripts/publish-packages.mjs`).
- Phases 6–8: Delivered zero-dependency multi-tenant `@sea-auth/rbac`, cookie-first `@sea-auth/client`, `@sea-auth/cli`, separated benchmarks (`npm run bench`, `npm run bench:db`), and full OWASP adversarial security regression tests.
- Phases 1–5: Shipped `sea-auth` Core Engine (Argon2id, hashed 256-bit sessions, Kahn DAG plugins), 5 native DB drivers, Drizzle & Prisma ORM bridges, 10 official framework adapters (Seakit, SvelteKit, Next.js, Nuxt, Hono, Elysia, Express, Fastify, ForgeJS, Zee), OAuth/OIDC + 4 social providers, Magic Link, Email/SMS OTP, TOTP 2FA, and WebAuthn Passkeys.

## Verified Exports & Anti-Hallucination Guardrails

- ONLY import symbols that appear in the Verified Exports list or in https://sea-auth.pages.dev/api-index.json.
- NEVER use subpath imports such as "sea-auth/client", "sea-auth/react", or "sea-auth/adapters/*"; every Sea Auth package exports exclusively from its package root (".").
- NEVER mix Better Auth (`betterAuth()`, `auth.api.getSession`), NextAuth (`NextAuth()`), or Lucia (`new Lucia()`) APIs into Sea Auth code.
- Verified symbols for this page: `CHANGELOG.md`, `v0.1.0`, `MIGRATION_V1.md`.
