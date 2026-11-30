# Sea Auth — Authorization System (`@sea-auth/rbac`)

`@sea-auth/rbac` is an independent, zero-dependency, strictly typed authorization library for TypeScript applications. It runs completely standalone or registers as an optional Sea Auth plugin (`rbacPlugin`).

---

## Architectural Guarantees

1. **Zero Runtime Dependencies**: Uses Web Standard APIs only (`globalThis.crypto`). `sea-auth` is strictly an optional `peerDependency` — standalone projects never need to install `sea-auth`.
2. **Compile-Time Permission Inference**: `defineAccessControl()` infers exact `"resource:action"`, `"resource:*"`, and `"*"` permission unions across role definitions, ABAC policies, and `can()` / `assertCan()` calls.
3. **Fail-Closed Evaluation Order**:
   1. Strict cross-tenant resource boundary check (`resource.organizationId !== organizationId` -> `cross_tenant_denied`).
   2. Strict team parent-tenant check (`team.organizationId !== organizationId` -> `team_tenant_mismatch`).
   3. Explicit direct member `deniedPermissions` check.
   4. Explicit role `deny` check (including inherited role denies — always overrides `*`).
   5. Dynamic ABAC policies (`'deny'` unconditionally overrides allows; thrown exceptions fail closed as `policy_error`).
   6. Direct member `directPermissions` allow check.
   7. Compiled DAG role `allow` check.
   8. Dynamic ABAC policy `'allow'` verdict (e.g., resource ownership).
   9. Default **DENY** (`default_denied`).
4. **Anti-Privilege-Escalation & Lockout Safety**:
   - Role hierarchy `rank` prevents an `admin` (rank `80`) from granting `owner` (rank `100`) or modifying/removing an `owner` (`AUTHZ_PRIVILEGE_ESCALATION_BLOCKED`).
   - Sole organization owner cannot be demoted or removed (`AUTHZ_LAST_OWNER_PROTECTED`).
   - Adding a user to a team strictly requires active membership in the team's parent organization (`AUTHZ_TENANT_ISOLATION_VIOLATION`).
   - Organization invitations are stored solely as SHA-256 hashes, single-use, expiring, and email-bound.

---

## Sea Auth Plugin HTTP Routes (`rbacPlugin`)

When registered on `SeaAuth({ plugins: [rbacPlugin({ rbac })] })`, all routes verify the server-side session cookie directly and derive the caller's identity strictly from the verified session (never trusting client-supplied `userId` or `ownerUserId`):

| Method | Path (under `basePath`) | Auth | Behavior |
| --- | --- | --- | --- |
| `GET` | `/rbac/organizations` | Required | Lists organizations & memberships for the authenticated user |
| `POST` | `/rbac/organizations` | Required | Creates an organization with authenticated user as `owner` |
| `POST` | `/rbac/check` | Required | Evaluates a permission decision for the authenticated user |
| `POST` | `/rbac/organizations/members` | Required | Adds a member with actor permission + rank-escalation checks |
| `POST` | `/rbac/invitations/accept` | Required | Accepts a single-use hashed invitation matching the session email |

---

## Seakit Integration (`@sea-auth/seakit`)

```ts
import { requirePermission } from '@sea-auth/seakit';

export async function load(event) {
  const { user } = await requirePermission(event, 'billing:manage', {
    check: rbac.toSeakitChecker({ organizationId: event.params.orgId }),
  });
  return { user };
}
```
