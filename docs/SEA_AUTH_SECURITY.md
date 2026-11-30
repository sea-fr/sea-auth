# Sea Auth — Security Architecture & Threat Model

> **Standards Alignment**: OWASP Authentication Cheat Sheet, OWASP Password Storage Cheat Sheet, OWASP Session Management Cheat Sheet, and OWASP ASVS v4.0 (Levels 2 & 3 where applicable).

---

## 1. Threat Model & Trust Boundaries

| Boundary | Untrusted Inputs | Primary Threats | Enforced Defenses |
| :--- | :--- | :--- | :--- |
| HTTP / Framework Ingress | Headers, Cookies, Query Params, JSON Bodies, Origin/Host | CSRF, Open Redirect, Host Header Poisoning, Prototype Pollution, DoS | Strict `trustedOrigins` validation, `basePath` sanitization, Origin/Sec-Fetch-Site verification, safe cookie flags |
| Credential Verification (Phase 2) | Email, Password, Reset Tokens | Brute Force, Credential Stuffing, Timing Side-Channels, User Enumeration | Argon2id hashing, constant-time digest comparison, generic `AUTH_INVALID_CREDENTIALS` public errors, rate limiting & progressive lockout |
| Session Storage (Phase 2) | Session Cookie Token | Session Fixation, DB Leak -> Session Hijacking, Stale Session Abuse | CSPRNG >= 256-bit tokens, SHA-256 hashed verifiers stored server-side, rotation on privilege elevation, idle & absolute TTLs |
| Plugin Extension Boundary (Phase 1) | Third-Party Plugins | Route Hijacking, Dependency Loops, Unhandled Exception Crashes, Secret Leakage | Frozen config, route collision rejection, DAG cycle check, error isolation, secret redaction in diagnostics |
| OAuth / OIDC / WebAuthn (Phase 5) | Callback `code`, `state`, ID Token, Attestation | CSRF/Mix-Up, Token Replay, Open Redirect, Algorithm Confusion | Mandatory PKCE (S256), cryptographic `state` & `nonce` binding, exact `redirect_uri` match, strict `iss`/`aud`/`exp` verification |

---

## 2. Phase 1 Enforced Security Invariants (Implemented & Tested)

1. **Secret Entropy Enforcement**:
   - In `production` mode (`environment: 'production'`), `config.secret` is mandatory and must be at least 32 characters with non-trivial uniqueness (rejects all-identical repeated characters and whitespace-only secrets).
   - `secret` is never included in `getDiagnostics()`, `redactConfig()`, or error payloads.
2. **Secure Cookie Defaults**:
   - `httpOnly: true` (blocks client-side JS exfiltration via XSS).
   - `sameSite: 'lax'` default (mitigates cross-site CSRF on top-level navigations).
   - `secure: true` default whenever `environment === 'production'`.
   - `__Host-` prefix validation: when enabled, requires `secure: true`, `path: '/'`, and no `domain` attribute per RFC 6265bis.
3. **OWASP-Safe Public Error Responses**:
   - `SeaAuthError.toPublicJSON()` returns only `{ error: { code, message } }` with standardized generic messages (e.g., `"Invalid email or password."` for credential failures), stripping internal `cause`, `details`, and stack traces.
4. **Input & Path Hardening**:
   - `basePath` rejects path traversal (`..`), control characters, whitespace, query strings, and fragments.
   - `trustedOrigins` rejects `javascript:`, `data:`, wildcard `*`, embedded credentials (`user:pass@host`), and non-`http(s)` protocols.
   - Duration parser rejects `NaN`, `Infinity`, negative values, and out-of-range durations to prevent integer overflow or accidental infinite sessions.
5. **OWASP Argon2id Parameter Floor**:
   - Default configuration: `memoryCost: 19456` (19 MiB), `timeCost: 2`, `parallelism: 1`, `hashLength: 32`.
   - Validation rejects insecure downgrades below OWASP minimum thresholds (`memoryCost < 12288`, `timeCost < 2`, `parallelism < 1`).
6. **Plugin Error Isolation & Route Integrity**:
   - Route collision checks prevent a malicious or misconfigured plugin from silently shadowing core or existing plugin auth endpoints.
   - Event bus and runtime plugin hooks isolate thrown errors and guard against recursive `plugin:error` loops.

---

## 3. Planned Security Controls (Phases 2–8)

- **Phase 2**: Argon2id hashing + automatic transparent rehash on parameter upgrade; CSPRNG 256-bit session tokens stored as SHA-256 verifiers; constant-time comparison (`crypto.timingSafeEqual`); single-use hashed email verification and password reset tokens with short TTL (15m–1h) and replay invalidation.
- **Phase 3**: Parameterized queries across PostgreSQL, MySQL, SQLite; operator-injection guards for MongoDB; atomic session revocation transactions.
- **Phase 4**: Framework-specific Origin/CSRF enforcement, safe `Set-Cookie` propagation, and Server-Side Data Access verification helpers for Next.js, Nuxt, SvelteKit, and Seakit.
- **Phase 5**: OAuth 2.0 PKCE + State + Nonce + exact redirect validation; TOTP RFC 6238 with replay window tracking & hashed backup codes; standard WebAuthn/FIDO2 verification with signCount anomaly checks.
- **Phase 6**: Deny-by-default RBAC & tenant isolation preventing cross-tenant IDOR / privilege escalation.
- **Phase 7**: `@sea-auth/client` cookie-first auth (never defaults to `localStorage`); `@sea-auth/cli doctor` static security audit with guaranteed secret redaction.
- **Phase 8**: Dedicated security regression test suite covering fixation, hijacking resistance, CSRF, brute force, replay, OAuth redirect/state attacks, timing invariants, and permission bypasses.

---

## 4. Security Verification Policy

No security control is considered complete until it has automated adversarial tests in Vitest. Every subsequent phase must add dedicated negative security tests alongside functional tests.
