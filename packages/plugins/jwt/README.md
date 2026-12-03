# @sea-auth/jwt

Stateless, short-lived JWT access tokens (`EdDSA` / `ES256`) and automatic JWKS key rotation for Sea Auth and downstream microservices.

- Asymmetric Web Crypto signing (`Ed25519` / `EdDSA` and `ECDSA P-256` / `ES256`)
- Zero Node-only runtime dependencies — 100% Web Standard Edge compatible
- Automatic key rotation with configurable overlap grace window and `/.well-known/jwks.json` endpoint
- OWASP JWT defenses: strict asymmetric allowlist (`alg: "none"` & HMAC confusion rejected), ignores untrusted header `jwk`/`jku`/`x5u` injection, and validates `iss`, `aud`, `exp`, `nbf`, and `sub`
- Standalone `verifyJwtAccessToken` and `createRemoteJwksVerifier` for microservice verification
