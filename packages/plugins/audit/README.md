# @sea-auth/audit

Structured security audit log and observability plugin for Sea Auth.

- Subscribes to `SeaAuthEventBus` security events (failed logins, password changes/resets, session revocations, rate limits, API key & JWT lifecycle, RBAC mutations)
- Tamper-evident append-only SHA-256 hash chain (`previousHash` + `integrityHash`) with `verifyChain()` audit verifier
- Automatic recursive PII/secret redaction so sensitive credentials never enter logs or telemetry
- Pluggable persistence sinks: In-memory store, parameterized SQL sink (`postgres` / `sqlite` / `mysql`), SSRF-safe HMAC-SHA256 signed webhook dispatcher, and OpenTelemetry span hooks
- 100% Web Standard Edge runtime compatible
