# @sea-auth/rbac

Standalone, zero-dependency, type-safe RBAC, ABAC policy engine, organizations, teams, and multi-tenant authorization system for TypeScript and [Sea Auth](../core).

## Key Features

- **Zero Runtime Dependencies**: Works standalone in Node.js, Bun, Deno, Edge runtimes, and browsers without requiring `sea-auth`.
- **Compile-Time Type Safety**: Infer exact `"resource:action"`, `"resource:*"`, and `"*"` unions via `defineAccessControl()`.
- **Fail-Closed Security**: Default deny, explicit `deny` overrides all allows (including `*`), DAG role inheritance cycle detection, fail-closed policy errors.
- **Strict Multi-Tenant Isolation**: Organization-scoped roles, cross-tenant resource & team boundary guards, anti-privilege-escalation rank ceilings, and last-owner protection.
- **Hashed Single-Use Invitations**: Invitations are stored as SHA-256 digests and verified against the recipient's email.
- **Optional Sea Auth & Seakit Bridge**: Register `rbacPlugin({ rbac })` on `SeaAuth` or pass `rbac.toSeakitChecker()` directly into `@sea-auth/seakit`'s `requirePermission()`.

## Quick Start (Standalone)

```ts
import { createRbac, defineAccessControl } from '@sea-auth/rbac';

const ac = defineAccessControl({
  project: ['create', 'read', 'update', 'delete'],
  billing: ['read', 'manage'],
} as const);

const roles = ac.defineRoles({
  viewer: { rank: 10, permissions: ['project:read'] },
  editor: { rank: 50, inherits: ['viewer'], permissions: ['project:create', 'project:update'] },
  owner: { rank: 100, permissions: ['*'] },
});

const rbac = createRbac({
  roles,
  policies: [
    ac.definePolicy({
      id: 'project-owner-delete',
      permissions: ['project:delete'],
      evaluate: ({ userId, resource }) =>
        resource?.ownerId === userId ? 'allow' : 'abstain',
    }),
  ],
});

const { organization } = await rbac.createOrganization({
  name: 'Acme Corp',
  ownerUserId: 'usr_1',
});

const allowed = await rbac.can({
  userId: 'usr_1',
  organizationId: organization.id,
  permission: 'billing:manage',
});
```

## Registering as a Sea Auth Plugin

```ts
import { SeaAuth } from 'sea-auth';
import { rbacPlugin } from '@sea-auth/rbac';

const auth = SeaAuth({
  secret: process.env.SEA_AUTH_SECRET!,
  database,
  plugins: [rbacPlugin({ rbac })],
});
```
