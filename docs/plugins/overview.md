# Sea Auth — Authentication, Enterprise SSO, API Security & Audit Plugins (Phases 5, 12 & 13)

Sea Auth ships 15 official plugin packages built strictly on top of the Phase 1 `definePlugin` + Kahn DAG `PluginManager` contract. `packages/core` remains untouched (`@noble/hashes` only).

---

## Plugin Dependency Graph

```text
sea-auth (Core Kernel)
 ├── @sea-auth/oauth
 │    ├── @sea-auth/google      (dependencies: ['oauth'])
 │    ├── @sea-auth/github      (dependencies: ['oauth'])
 │    ├── @sea-auth/microsoft   (dependencies: ['oauth'])
 │    └── @sea-auth/facebook    (dependencies: ['oauth'])
 ├── @sea-auth/magic-link
 ├── @sea-auth/otp              (emailOtpPlugin / phoneOtpPlugin presets)
 ├── @sea-auth/two-factor       (RFC 6238 TOTP + single-use hashed backup codes)
 ├── @sea-auth/passkey          (W3C WebAuthn / FIDO2 ES256 & RS256 + device management)
 ├── @sea-auth/api-keys         (Phase 12 — Scoped prefixed API keys + RBAC least-privilege)
 ├── @sea-auth/jwt              (Phase 12 — Stateless EdDSA/ES256 JWT + JWKS auto-rotation)
 ├── @sea-auth/audit            (Phase 12 — Hash-chained EventBus audit logs + OTel spans)
 ├── @sea-auth/saml             (Phase 13 — SAML 2.0 SP, Exc-C14N & XSW/XXE defenses)
 ├── @sea-auth/scim             (Phase 13 — Tenant-isolated SCIM 2.0 Users & Groups -> RBAC)
 └── @sea-auth/admin            (Phase 13 — Audited ban/role & time-bounded impersonation)
```

---

## Package Summary & HTTP Endpoints

| Package | Purpose | Registered Routes (under `basePath`) |
| --- | --- | --- |
| `@sea-auth/oauth` | OAuth 2.0 & OIDC engine, PKCE S256, state/nonce, JWKS verification, account linking | `/oauth/:provider/authorize`, `/oauth/:provider/callback` |
| `@sea-auth/google` | Google OAuth 2.0 + OIDC provider (`hd`, `access_type`, `prompt`) | `GET /oauth/google/authorize`, `GET /oauth/google/callback` |
| `@sea-auth/github` | GitHub OAuth 2.0 + `/user/emails` primary verified email fallback | `GET /oauth/github/authorize`, `GET /oauth/github/callback` |
| `@sea-auth/microsoft` | Microsoft Entra ID / Azure AD OIDC with tenant config | `GET /oauth/microsoft/authorize`, `GET /oauth/microsoft/callback` |
| `@sea-auth/facebook` | Meta / Facebook OAuth 2.0 + HMAC-SHA256 `appsecret_proof` | `GET /oauth/facebook/authorize`, `GET /oauth/facebook/callback` |
| `@sea-auth/magic-link` | Passwordless single-use email sign-in links | `POST /magic-link/request`, `GET /magic-link/verify` |
| `@sea-auth/otp` | Unified Email OTP & Phone OTP (E.164) with presets | `POST /otp/email/send`, `POST /otp/email/verify`, `POST /otp/phone/send`, `POST /otp/phone/verify` |
| `@sea-auth/two-factor` | RFC 6238 TOTP + AES-256-GCM at-rest secrets + backup codes | `POST /two-factor/setup`, `POST /two-factor/verify-setup`, `POST /two-factor/verify`, `POST /two-factor/disable` |
| `@sea-auth/passkey` | WebAuthn / FIDO2 passkeys (`ES256`, `RS256`) & trusted device management | `POST /passkey/register/options`, `POST /passkey/register/verify`, `POST /passkey/authenticate/options`, `POST /passkey/authenticate/verify`, `GET /passkey/list` |
| `@sea-auth/api-keys` | Prefixed SHA-256 API keys, per-key rate limits, rotation & RBAC enforcement | `GET /api-keys`, `POST /api-keys`, `POST /api-keys/revoke`, `POST /api-keys/rotate`, `POST /api-keys/verify` |
| `@sea-auth/jwt` | Web Crypto `EdDSA`/`ES256` JWT issuance, key rotation & remote JWKS verification | `GET /.well-known/jwks.json`, `POST /jwt/token`, `POST /jwt/verify`, `POST /jwt/rotate` |
| `@sea-auth/audit` | Tamper-evident hash-chained audit logs, SQL/HMAC-webhook sinks & OpenTelemetry hooks | `GET /audit/logs` |
| `@sea-auth/saml` | Enterprise SAML 2.0 SP (Okta, Entra ID, Google Workspace) with Exc-C14N & XSW defenses | `GET /saml/:provider/metadata`, `GET /saml/:provider/login`, `POST /saml/:provider/acs` |
| `@sea-auth/scim` | Tenant-isolated SCIM 2.0 (`RFC 7643`/`7644`) provisioning synced to `@sea-auth/rbac` Teams | `/scim/v2/ServiceProviderConfig`, `/scim/v2/Schemas`, `/scim/v2/ResourceTypes`, `/scim/v2/Users`, `/scim/v2/Groups` |
| `@sea-auth/admin` | Audited admin user management & time-bounded, non-extendable impersonation | `POST /admin/users/{ban,unban,set-role}`, `POST /admin/impersonate`, `POST /admin/impersonate/stop`, `GET /admin/impersonate/status` |

---

## Security Controls Enforced by Default

1. **OAuth 2.0 & OIDC Hardening**:
   - Mandatory PKCE `S256` with 256-bit CSPRNG verifiers (no `plain` downgrade).
   - Single-use hashed `state` + `nonce` bound to `providerId` (blocks provider mix-up and callback replay).
   - Asymmetric Web Crypto JWKS ID token verification (`RS256`, `ES256`, `PS256`); rejects `alg: "none"` and HMAC key confusion.
   - SSRF guard blocking private/link-local/metadata IP ranges and plain HTTP provider URLs.
   - Safe account linking: never auto-links an existing user on an unverified provider email; refuses to unlink the user's sole authentication method when no password is set.

2. **Passwordless Magic Link & OTP**:
   - Magic links use 256-bit CSPRNG tokens stored solely as SHA-256 hashes, consumed atomically with strict `AUTH_TOKEN_REPLAYED` rejection, `trustedOrigins` open-redirect protection, rate limiting, and anti-enumeration responses when `autoCreateUser: false`.
   - OTP codes use rejection-sampled CSPRNG digits (zero modulo bias), salted keyed SHA-256 verification, strict `maxAttempts` challenge destruction, resend cooldown, and E.164 phone normalization.

3. **Two-Factor Authentication (TOTP & Backup Codes)**:
   - RFC 6238 / RFC 4226 TOTP verified against official RFC 6238 test vectors (`SHA-1`, `SHA-256`, `SHA-512`).
   - TOTP secrets encrypted at rest with AES-256-GCM (`v1:<iv>:<ciphertext>`).
   - Strict step-replay rejection (`step <= lastUsedStep` throws `AUTH_TOKEN_REPLAYED`).
   - Single-use keyed SHA-256 hashed backup recovery codes + brute-force lockout + two-step login challenge tokens.

4. **WebAuthn / FIDO2 Passkeys**:
   - Single-use 256-bit CSPRNG registration and authentication challenges.
   - Strict `clientDataJSON` (`type`, `challenge`, exact `origin`) and binary `authenticatorData` (`SHA-256(rpId)`, `UP`, `UV` flags) validation.
   - Real Web Crypto `ES256` (IEEE P1363 + ASN.1 DER normalization) and `RS256` signature verification over `authenticatorData || SHA-256(clientDataJSON)`.
   - Monotonic `signCount` clone detection (`SECURITY_SUSPICIOUS_ACTIVITY`) and ownership-checked device management (`listPasskeys`, `renamePasskey`, `deletePasskey`).

5. **Scoped API Keys, Stateless JWTs & Tamper-Evident Audit Logs (Phase 12)**:
   - `@sea-auth/api-keys`: Returns plaintext keys once on issuance, stores only SHA-256 hashes (`keyHash`), enforces sliding-window per-key rate limits and organization boundaries, and evaluates live `@sea-auth/rbac` least-privilege rules.
   - `@sea-auth/jwt`: Signs compact JWTs exclusively with `EdDSA` / `ES256`, rotates active keys with grace-window overlap, rejects `alg: "none"`, HMAC confusion, and embedded `jwk`/`jku`/`x5u`/`x5c` headers, and blocks non-HTTPS/private/metadata JWKS URLs.
   - `@sea-auth/audit`: Subscribes to `SeaAuthEventBus` with serialized SHA-256 hash chaining (`verifyAuditChain`), recursive secret redaction, parameterized SQL persistence, SSRF-safe HMAC-SHA256 webhook delivery, OpenTelemetry span hooks, and fail-closed `GET /audit/logs`.

6. **Enterprise SAML 2.0, SCIM 2.0 & Audited Admin Impersonation (Phase 13)**:
   - `@sea-auth/saml`: Strict Web Standard XML parser blocking `<!DOCTYPE`/`<!ENTITY` XXE injection, Exclusive XML C14N (`exc-c14n#`), XSW1–XSW8 topological validation, certificate pinning, SP-initiated `InResponseTo` single-use CSRF binding, and assertion replay cache.
   - `@sea-auth/scim`: SHA-256 hashed tenant-bound Bearer tokens (`sa_scim_*`), strict cross-tenant IDOR isolation (`404` across org boundaries), allowlisted RFC 7644 filter compiler blocking prototype properties, and automatic session revocation on deprovision.
   - `@sea-auth/admin`: Strict role rank-ceiling privilege-escalation locks, immediate active session invalidation on ban, anti-chained-impersonation lock, and non-extendable `absoluteExpiresAt` impersonation TTL with mandatory audit claims.
