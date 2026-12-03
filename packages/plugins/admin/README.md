# @sea-auth/admin

Audited Admin User Management & Time-Bounded Impersonation plugin for Sea Auth.

- Role-rank privilege-escalation locks (`superadmin > owner > admin > staff > member > viewer`) blocking self-ban/self-delete, higher/equal-rank target mutations, and nested impersonation
- Time-bounded non-extendable impersonation sessions (`absoluteExpiresAt`) stamped with mandatory audit claims (`impersonatedBy`, `impersonatorEmail`, `impersonationReason`, `impersonationExpiresAt`)
- Automatic active session revocation on `banUser` and runtime ban enforcement
- Structured `admin:*` `SeaAuthEventBus` emissions directly compatible with `@sea-auth/audit`
- 100% Web Standard Edge compatible (zero Node-only runtime dependencies)
