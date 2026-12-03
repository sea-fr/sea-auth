# @sea-auth/scim

SCIM 2.0 (`RFC 7643` / `RFC 7644`) enterprise directory sync & automated provisioning plugin for Sea Auth.

- Tenant-isolated SCIM Bearer tokens (`sa_scim_...`) stored solely as SHA-256 hashes and pinned to a strict `organizationId`
- Full `Users` (`/scim/v2/Users`) and `Groups` (`/scim/v2/Groups`) CRUD + `PATCH` (`add` / `replace` / `remove`) + RFC 7644 filter queries
- Direct bidirectional sync with `@sea-auth/rbac` Organizations and Teams, plus automatic session revocation on deprovisioning (`active: false` / `DELETE`)
- Safe allowlisted filter parser blocking prototype pollution & filter injection
- 100% Web Standard Edge compatible (zero Node-only runtime dependencies)
