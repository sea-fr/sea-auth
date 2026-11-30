import type { PermissionOf, PolicyDefinition, ResourceContext, ResourceStatements, RoleDefinition, RoleMap } from './types';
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
export declare function parsePermission(permission: string): ParsedPermission;
/**
 * Evaluates whether a granted/denied `pattern` covers the `requested` permission.
 * Supports exact matches, resource wildcards (`project:*`), and global wildcard (`*`).
 */
export declare function matchesPermission(pattern: string, requested: string): boolean;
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
export declare function compileRoleRegistry<TPermission extends string>(roles: RoleMap<TPermission>): ReadonlyMap<string, CompiledRole<TPermission>>;
export interface AccessControlBuilder<TStatements extends ResourceStatements> {
    readonly statements: TStatements;
    readonly defineRole: (role: Omit<RoleDefinition<PermissionOf<TStatements>>, 'name'> & {
        readonly name?: string;
    }) => RoleDefinition<PermissionOf<TStatements>>;
    readonly defineRoles: <TRoles extends Record<string, Omit<RoleDefinition<PermissionOf<TStatements>>, 'name'>>>(roles: TRoles) => {
        readonly [K in keyof TRoles & string]: RoleDefinition<PermissionOf<TStatements>>;
    };
    readonly definePolicy: <TResource extends ResourceContext = ResourceContext>(policy: PolicyDefinition<PermissionOf<TStatements>, TResource>) => PolicyDefinition<PermissionOf<TStatements>, TResource>;
    readonly isValidPermission: (permission: string) => permission is PermissionOf<TStatements>;
}
/**
 * Creates a strictly typed Access Control schema for defining roles, permissions, and ABAC policies
 * with full TypeScript autocomplete and compile-time safety.
 */
export declare function defineAccessControl<const TStatements extends ResourceStatements>(statements: TStatements): AccessControlBuilder<TStatements>;
/**
 * Default SaaS multi-tenant role preset (`owner > admin > member > viewer`).
 */
export declare const DEFAULT_SAAS_STATEMENTS: {
    readonly organization: readonly ['read', 'update', 'delete'];
    readonly member: readonly ['read', 'invite', 'update_role', 'remove'];
    readonly team: readonly ['create', 'read', 'update', 'delete', 'manage_members'];
    readonly project: readonly ['create', 'read', 'update', 'delete'];
    readonly billing: readonly ['read', 'manage'];
};
export type DefaultSaasPermission = PermissionOf<typeof DEFAULT_SAAS_STATEMENTS>;
export declare const DEFAULT_SAAS_ROLES: RoleMap<DefaultSaasPermission>;
//# sourceMappingURL=permissions.d.ts.map