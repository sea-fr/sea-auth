import type { UseOrganizationResult, UsePermissionInput, UsePermissionResult, UseSeaAuthResult, UseSessionResult, UseUserResult } from './types';
/**
 * Returns the full Sea Auth client, reactive session state, and active multi-tenant workspace helpers.
 */
export declare function useSeaAuth(): UseSeaAuthResult;
/**
 * Reactive session hook wired directly to `@sea-auth/client`'s `ReactiveSessionStore`.
 */
export declare function useSession(): UseSessionResult;
/**
 * Focused hook for reading and mutating the authenticated user profile.
 */
export declare function useUser(): UseUserResult;
/**
 * Multi-tenant workspace hook for listing, switching, and creating `@sea-auth/rbac` organizations.
 */
export declare function useOrganization(): UseOrganizationResult;
/**
 * Fail-closed RBAC/ABAC permission check hook reactive to the active user and organization.
 */
export declare function usePermission(input: UsePermissionInput): UsePermissionResult;
//# sourceMappingURL=hooks.d.ts.map