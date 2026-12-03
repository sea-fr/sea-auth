# @sea-auth/api-keys

Official Personal Access Tokens (PAT) and Service Account API Keys plugin for Sea Auth.

- Identifiable prefixes (e.g. `sa_live_...`, `sa_test_...`) with strict prefix validation
- Raw secrets returned once on creation/rotation and stored exclusively as SHA-256 verifiers
- Constant-time hash verification, expiration, revocation, and atomic rotation
- Direct permission-scope matching and optional `@sea-auth/rbac` least-privilege enforcement
- Per-key sliding-window rate limiting and 100% Web Standard Edge runtime compatibility
