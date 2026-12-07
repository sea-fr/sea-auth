---
title: "Authorization, RBAC & Multi-Tenancy"
slug: "authorization-rbac"
category: "Plugins"
version: "0.1.0"
canonical_url: "https://sea-auth.pages.dev/docs/authorization-rbac"
markdown_url: "https://sea-auth.pages.dev/docs/authorization-rbac.md"
topic_bundle: "https://sea-auth.pages.dev/llms-plugins.txt"
api_index: "https://sea-auth.pages.dev/api-index.json"
package: "@sea-auth/rbac"
estimated_tokens: 1557
---
# Authorization, RBAC & Multi-Tenancy

> Use @sea-auth/rbac standalone (zero runtime dependencies) or as a full-stack Sea Auth plugin with DAG role inheritance, ABAC policies, organizations, teams, and invitations.

- **Canonical URL**: https://sea-auth.pages.dev/docs/authorization-rbac
- **Markdown URL**: https://sea-auth.pages.dev/docs/authorization-rbac.md
- **Topic Bundle**: https://sea-auth.pages.dev/llms-plugins.txt
- **Category**: Plugins
- **Package**: `@sea-auth/rbac`
- **Package Contract**: https://sea-auth.pages.dev/packages/rbac.md

## 1. Standalone Zero-Dependency RBAC & ABAC Policy Engine

```ts
// File: src/rbac.ts
import { createRbac, DEFAULT_SAAS_ROLES, defineAccessControl } from '@sea-auth/rbac';

const ac = defineAccessControl({
  project: ['create', 'read', 'update', 'delete'],
  billing: ['read', 'manage'],
} as const);

export const rbac = createRbac({
  roles: DEFAULT_SAAS_ROLES,
  policies: [
    ac.definePolicy({
      id: 'owner-can-delete',
      permissions: ['project:delete'],
      evaluate: ({ userId, resource }) =>
        resource?.ownerId === userId ? 'allow' : 'abstain',
    }),
  ],
});

// Bridges cleanly to @sea-auth/seakit requirePermission()
export const permissionChecker = rbac.toSeakitChecker();
```

## 2. Multi-Tenant Organizations, Teams & Invitations (Server + Client SDK)

When registered via rbacPlugin({ engine: rbac }), Sea Auth exposes multi-tenant organization and permission endpoints (/api/auth/rbac/*) that integrate directly with authClient.rbac:

```ts
// File: src/rbac-multi-tenant.ts
import { SeaAuth } from 'sea-auth';
import { rbacPlugin } from '@sea-auth/rbac';
import { rbac } from './rbac';
import { authClient } from './auth-client';

export const auth = SeaAuth({
  secret: process.env.SEA_AUTH_SECRET!,
  database: myAdapter,
  plugins: [rbacPlugin({ engine: rbac })],
});

// Client SDK multi-tenant operations:
// 1. Create an organization (creator becomes 'owner' automatically)
const org = await authClient.rbac.createOrganization({
  name: 'Acme Engineering',
  slug: 'acme-eng',
});

// 2. Add or invite members with rank-ceiling enforcement
await authClient.rbac.addMember({
  organizationId: 'org_123',
  userId: 'usr_456',
  roles: ['admin'],
});

// 3. Check fine-grained permission for the active user in an organization
const check = await authClient.rbac.check({
  organizationId: 'org_123',
  permission: 'project:delete',
});
```

## 3. Multi-Tenant Security Guarantees

- Circular role inheritance is rejected at initialization via DFS cycle detection.
- Explicit deny overrides wildcard (*) permissions and policy errors fail closed.
- Cross-tenant resource and team mismatches are unconditionally denied.
- Rank ceilings prevent privilege escalation, and the sole organization owner cannot be removed or demoted.

## Verified Exports & Anti-Hallucination Guardrails

- ONLY import symbols that appear in the Verified Exports list or in https://sea-auth.pages.dev/api-index.json.
- NEVER use subpath imports such as "sea-auth/client", "sea-auth/react", or "sea-auth/adapters/*"; every Sea Auth package exports exclusively from its package root (".").
- NEVER mix Better Auth (`betterAuth()`, `auth.api.getSession`), NextAuth (`NextAuth()`), or Lucia (`new Lucia()`) APIs into Sea Auth code.
- For this topic, install and import directly from `@sea-auth/rbac` (v0.1.0).
- Verified symbols for this page: `compileRoleRegistry`, `createMemoryRbacStore`, `createRbac`, `DEFAULT_SAAS_ROLES`, `DEFAULT_SAAS_STATEMENTS`, `defineAccessControl`, `generateEntityId`, `generateOpaqueToken`, `matchesPermission`, `normalizeSlug`, `parsePermission`, `RbacAuthorizationError` (+5 more in /api-index.json).

### Verified Runtime Exports from `@sea-auth/rbac@0.1.0` (extracted from `.d.ts`)

| Symbol | Kind | Signature |
| --- | --- | --- |
| `compileRoleRegistry` | `function` | `function compileRoleRegistry<TPermission extends string>(roles: RoleMap<TPermission>): ReadonlyMap<string, CompiledRole<TPermission>>` |
| `createMemoryRbacStore` | `function` | `function createMemoryRbacStore(): RbacStore` |
| `createRbac` | `function` | `function createRbac<TPermission extends string = string>(options?: CreateRbacOptions<TPermission>): RbacEngine<TPermission>` |
| `DEFAULT_SAAS_ROLES` | `const` | `const DEFAULT_SAAS_ROLES: RoleMap<DefaultSaasPermission>` |
| `DEFAULT_SAAS_STATEMENTS` | `const` | `const DEFAULT_SAAS_STATEMENTS: { readonly organization: readonly ['read', 'update', 'delete']; readonly member: readonly ['read', 'invite', 'update_role', 'remove']; readonly team: readonly ['create', 'read', 'update', …` |
| `defineAccessControl` | `function` | `function defineAccessControl<const TStatements extends ResourceStatements>(statements: TStatements): AccessControlBuilder<TStatements>` |
| `generateEntityId` | `function` | `function generateEntityId(prefix: string): string` |
| `generateOpaqueToken` | `function` | `function generateOpaqueToken(byteLength?: number): string` |
| `matchesPermission` | `function` | `function matchesPermission(pattern: string, requested: string): boolean` |
| `normalizeSlug` | `function` | `function normalizeSlug(raw: string): string` |
| `parsePermission` | `function` | `function parsePermission(permission: string): ParsedPermission` |
| `RbacAuthorizationError` | `class` | `class RbacAuthorizationError extends RbacError` |
| `RbacConfigurationError` | `class` | `class RbacConfigurationError extends RbacError` |
| `RbacEngine` | `class` | `class RbacEngine <TPermission extends string = string>` |
| `RbacError` | `class` | `class RbacError extends Error` |
| `rbacPlugin` | `function` | `function rbacPlugin<TPermission extends string = string>(options?: RbacPluginOptions<TPermission>): SeaAuthPlugin<'rbac', RbacPluginOptions<TPermission>, RbacExtension<TPermission>>` |
| `sha256HexAsync` | `function` | `function sha256HexAsync(input: string): Promise<string>` |
