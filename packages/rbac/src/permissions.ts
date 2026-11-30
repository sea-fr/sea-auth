import { RbacConfigurationError } from './errors';
import type {
  PermissionOf,
  PolicyDefinition,
  ResourceContext,
  ResourceStatements,
  RoleDefinition,
  RoleMap,
} from './types';

const PERMISSION_SEGMENT_REGEX = /^[a-z0-9][a-z0-9._-]{0,63}$/i;

export interface ParsedPermission {
  readonly raw: string;
  readonly resource: string;
  readonly action: string;
  readonly isGlobalWildcard: boolean;
  readonly isResourceWildcard: boolean;
}

/**
 * Parses and validates a permission string (`"*"`, `"resource:*"`, or `"resource:action"`).
 */
export function parsePermission(permission: string): ParsedPermission {
  const trimmed = permission.trim();
  if (trimmed === '*') {
    return {
      raw: '*',
      resource: '*',
      action: '*',
      isGlobalWildcard: true,
      isResourceWildcard: false,
    };
  }

  const colonIdx = trimmed.indexOf(':');
  if (colonIdx <= 0 || colonIdx !== trimmed.lastIndexOf(':')) {
    throw new RbacConfigurationError(
      'AUTHZ_CONFIG_INVALID',
      `Invalid permission syntax "${permission}". Expected "*", "resource:*", or "resource:action".`
    );
  }

  const resource = trimmed.slice(0, colonIdx);
  const action = trimmed.slice(colonIdx + 1);

  if (!PERMISSION_SEGMENT_REGEX.test(resource)) {
    throw new RbacConfigurationError(
      'AUTHZ_CONFIG_INVALID',
      `Invalid resource identifier "${resource}" in permission "${permission}".`
    );
  }

  if (action !== '*' && !PERMISSION_SEGMENT_REGEX.test(action)) {
    throw new RbacConfigurationError(
      'AUTHZ_CONFIG_INVALID',
      `Invalid action identifier "${action}" in permission "${permission}".`
    );
  }

  return {
    raw: `${resource}:${action}`,
    resource,
    action,
    isGlobalWildcard: false,
    isResourceWildcard: action === '*',
  };
}

/**
 * Evaluates whether a granted/denied `pattern` covers the `requested` permission.
 * Supports exact matches, resource wildcards (`project:*`), and global wildcard (`*`).
 */
export function matchesPermission(pattern: string, requested: string): boolean {
  const p = parsePermission(pattern);
  const r = parsePermission(requested);

  if (p.isGlobalWildcard) return true;
  if (p.resource !== r.resource) return false;
  if (p.isResourceWildcard) return true;
  return p.action === r.action;
}

export interface CompiledRole<TPermission extends string = string> {
  readonly name: string;
  readonly description?: string;
  readonly rank: number;
  readonly inherits: readonly string[];
  readonly allow: readonly TPermission[];
  readonly deny: readonly TPermission[];
}

/**
 * Compiles and validates a role registry, expanding DAG inheritance while rejecting
 * missing parent roles and circular inheritance graphs (`A -> B -> A`).
 */
export function compileRoleRegistry<TPermission extends string>(
  roles: RoleMap<TPermission>
): ReadonlyMap<string, CompiledRole<TPermission>> {
  const names = Object.keys(roles);
  const compiled = new Map<string, CompiledRole<TPermission>>();
  const visiting = new Set<string>();
  const visited = new Set<string>();

  function resolveRole(roleKey: string, stack: string[]): CompiledRole<TPermission> {
    const cached = compiled.get(roleKey);
    if (cached) return cached;

    const def = roles[roleKey];
    if (!def) {
      throw new RbacConfigurationError(
        'AUTHZ_CONFIG_INVALID',
        `Role "${roleKey}" referenced in inheritance chain does not exist.`
      );
    }

    if (visiting.has(roleKey)) {
      const cycle = [...stack.slice(stack.indexOf(roleKey)), roleKey].join(' -> ');
      throw new RbacConfigurationError(
        'AUTHZ_ROLE_CYCLE_DETECTED',
        `Circular role inheritance detected: ${cycle}`
      );
    }

    visiting.add(roleKey);
    const allowSet = new Set<TPermission>();
    const denySet = new Set<TPermission>();
    const parentChain = def.inherits ?? [];

    for (const parentName of parentChain) {
      if (!roles[parentName]) {
        throw new RbacConfigurationError(
          'AUTHZ_CONFIG_INVALID',
          `Role "${roleKey}" inherits from unknown role "${parentName}".`
        );
      }
      const parent = resolveRole(parentName, [...stack, roleKey]);
      for (const perm of parent.allow) allowSet.add(perm);
      for (const perm of parent.deny) denySet.add(perm);
    }

    for (const perm of def.permissions) {
      parsePermission(perm);
      allowSet.add(perm);
    }
    for (const perm of def.deny ?? []) {
      parsePermission(perm);
      denySet.add(perm);
    }

    visiting.delete(roleKey);
    visited.add(roleKey);

    const resolved: CompiledRole<TPermission> = {
      name: roleKey,
      ...(def.description !== undefined ? { description: def.description } : {}),
      rank: def.rank ?? 0,
      inherits: [...parentChain],
      allow: Array.from(allowSet),
      deny: Array.from(denySet),
    };
    compiled.set(roleKey, resolved);
    return resolved;
  }

  for (const name of names) {
    if (!visited.has(name)) {
      resolveRole(name, []);
    }
  }

  return compiled;
}

export interface AccessControlBuilder<TStatements extends ResourceStatements> {
  readonly statements: TStatements;
  readonly defineRole: (
    role: Omit<RoleDefinition<PermissionOf<TStatements>>, 'name'> & { readonly name?: string }
  ) => RoleDefinition<PermissionOf<TStatements>>;
  readonly defineRoles: <TRoles extends Record<string, Omit<RoleDefinition<PermissionOf<TStatements>>, 'name'>>>(
    roles: TRoles
  ) => { readonly [K in keyof TRoles & string]: RoleDefinition<PermissionOf<TStatements>> };
  readonly definePolicy: <TResource extends ResourceContext = ResourceContext>(
    policy: PolicyDefinition<PermissionOf<TStatements>, TResource>
  ) => PolicyDefinition<PermissionOf<TStatements>, TResource>;
  readonly isValidPermission: (permission: string) => permission is PermissionOf<TStatements>;
}

/**
 * Creates a strictly typed Access Control schema for defining roles, permissions, and ABAC policies
 * with full TypeScript autocomplete and compile-time safety.
 */
export function defineAccessControl<const TStatements extends ResourceStatements>(
  statements: TStatements
): AccessControlBuilder<TStatements> {
  for (const [resource, actions] of Object.entries(statements)) {
    if (!PERMISSION_SEGMENT_REGEX.test(resource)) {
      throw new RbacConfigurationError(
        'AUTHZ_CONFIG_INVALID',
        `Invalid resource name "${resource}" in access control statements.`
      );
    }
    for (const action of actions) {
      if (!PERMISSION_SEGMENT_REGEX.test(action)) {
        throw new RbacConfigurationError(
          'AUTHZ_CONFIG_INVALID',
          `Invalid action "${action}" for resource "${resource}".`
        );
      }
    }
  }

  return {
    statements,
    defineRole(role) {
      return {
        name: role.name ?? 'custom',
        ...(role.description !== undefined ? { description: role.description } : {}),
        ...(role.rank !== undefined ? { rank: role.rank } : {}),
        ...(role.inherits !== undefined ? { inherits: role.inherits } : {}),
        permissions: role.permissions,
        ...(role.deny !== undefined ? { deny: role.deny } : {}),
      };
    },
    defineRoles(roles) {
      const out: Record<string, RoleDefinition<PermissionOf<TStatements>>> = {};
      for (const [key, def] of Object.entries(roles)) {
        out[key] = {
          name: key,
          ...(def.description !== undefined ? { description: def.description } : {}),
          ...(def.rank !== undefined ? { rank: def.rank } : {}),
          ...(def.inherits !== undefined ? { inherits: def.inherits } : {}),
          permissions: def.permissions,
          ...(def.deny !== undefined ? { deny: def.deny } : {}),
        };
      }
      return out as { readonly [K in keyof typeof roles & string]: RoleDefinition<PermissionOf<TStatements>> };
    },
    definePolicy(policy) {
      return policy;
    },
    isValidPermission(permission): permission is PermissionOf<TStatements> {
      try {
        const parsed = parsePermission(permission);
        if (parsed.isGlobalWildcard) return true;
        const allowedActions = statements[parsed.resource];
        if (!allowedActions) return false;
        if (parsed.isResourceWildcard) return true;
        return allowedActions.includes(parsed.action);
      } catch {
        return false;
      }
    },
  };
}

/**
 * Default SaaS multi-tenant role preset (`owner > admin > member > viewer`).
 */
export const DEFAULT_SAAS_STATEMENTS = {
  organization: ['read', 'update', 'delete'],
  member: ['read', 'invite', 'update_role', 'remove'],
  team: ['create', 'read', 'update', 'delete', 'manage_members'],
  project: ['create', 'read', 'update', 'delete'],
  billing: ['read', 'manage'],
} as const;

export type DefaultSaasPermission = PermissionOf<typeof DEFAULT_SAAS_STATEMENTS>;

export const DEFAULT_SAAS_ROLES: RoleMap<DefaultSaasPermission> = defineAccessControl(
  DEFAULT_SAAS_STATEMENTS
).defineRoles({
  viewer: {
    description: 'Read-only access to organization resources and projects.',
    rank: 10,
    permissions: ['organization:read', 'member:read', 'team:read', 'project:read'],
  },
  member: {
    description: 'Standard contributor able to create and update projects.',
    rank: 40,
    inherits: ['viewer'],
    permissions: ['project:create', 'project:update'],
  },
  admin: {
    description: 'Organization administrator managing teams, members, and projects (except org deletion).',
    rank: 80,
    inherits: ['member'],
    permissions: ['organization:update', 'member:*', 'team:*', 'project:*', 'billing:read'],
    deny: ['organization:delete'],
  },
  owner: {
    description: 'Full tenant owner including billing management and organization lifecycle.',
    rank: 100,
    permissions: ['*'],
  },
});
