# Security Policy

## Supported Versions

| Version | Supported | Notes |
| --- | --- | --- |
| `0.1.x` | Yes | Active release branch across all 45 workspace packages |

## Security Architecture & Invariants

Sea Auth enforces OWASP Authentication, Session Management, and Password Storage Cheat Sheet controls by default:

- **Password Storage**: Argon2id (`@noble/hashes`) with OWASP baseline floors (`memoryCost >= 12288 KiB`, default `19456 KiB`, `timeCost >= 2`) and transparent rehash-on-upgrade.
- **Session Storage**: 256-bit CSPRNG opaque tokens persisted exclusively as SHA-256 verifiers (`hashVerifier: true`) with sliding (`expiresIn`) + absolute (`absoluteMaxAge`) expiration and atomic rotation.
- **CSRF & Origin Protection**: Strict `trustedOrigins` and `Sec-Fetch-Site` validation on mutating routes (`Origin: null` blocked); `HttpOnly`, `SameSite`, and `Secure` cookie defaults.
- **Open Redirect Prevention**: `validateRedirectUrl` blocks external origins not in `trustedOrigins`, protocol-relative `//`, and `javascript:`/`data:` URIs.
- **OAuth 2.0 / OIDC & MFA**: Mandatory PKCE S256, provider-bound single-use hashed `state`/`nonce`, asymmetric Web Crypto JWKS verification (`alg: "none"` blocked), AES-256-GCM encrypted TOTP secrets with step-replay rejection, and WebAuthn `signCount` clone detection.
- **Secret Redaction**: `redactConfig()`, `auth.getDiagnostics()`, `SeaAuthError.toPublicJSON()`, and `@sea-auth/cli` (`doctor`, `info`) unconditionally redact secrets and database credentials.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

1. Use the repository's private **GitHub Security Advisories** tab once the public repository URL is bound, or contact the maintainers privately.
2. Include a minimal reproduction, affected package name(s) (`sea-auth`, `@sea-auth/*`), and configuration details (with secrets redacted).
3. You can run the automated OWASP adversarial regression suite locally at any time with:

```bash
npx vitest run tests/owasp-security-suite.test.ts
```
