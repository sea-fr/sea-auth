# Sea Auth — Advanced Authentication Plugins (Phase 5)

Phase 5 introduces 9 official, zero-core-bloat authentication plugin packages built strictly on top of the Phase 1 `definePlugin` + Kahn DAG `PluginManager` contract. `packages/core` remains untouched (`@noble/hashes` only).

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
 └── @sea-auth/passkey          (W3C WebAuthn / FIDO2 ES256 & RS256 + device management)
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
