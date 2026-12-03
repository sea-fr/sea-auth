import type { SeaAuthClient } from '@sea-auth/client';
import type { SvelteAuthBundle, SvelteAuthOptions, SvelteOrganizationStore, SveltePermissionInput, SveltePermissionStore, SvelteSessionStore, SvelteUserStore } from './types';
/**
 * Creates a Svelte Readable store (`$session`) bound to `client.session`.
 */
export declare function createSessionStore(client: SeaAuthClient, options?: Pick<SvelteAuthOptions, 'initialUser' | 'initialSession' | 'autoFetch'>): SvelteSessionStore;
/**
 * Creates a derived Svelte Readable user store (`$user`).
 */
export declare function createUserStore(sessionStore: SvelteSessionStore, client: SeaAuthClient): SvelteUserStore;
/**
 * Creates a multi-tenant Svelte Readable organization store (`$organization`).
 */
export declare function createOrganizationStore(client: SeaAuthClient, sessionStore: SvelteSessionStore, options?: Pick<SvelteAuthOptions, 'initialOrganizations' | 'initialActiveOrganizationId' | 'autoFetchOrganizations'>): SvelteOrganizationStore;
/**
 * Creates a reactive RBAC permission store (`$permission`) that re-evaluates on user or workspace changes.
 */
export declare function createPermissionStore(client: SeaAuthClient, sessionStore: SvelteSessionStore, organizationStore: SvelteOrganizationStore, input: SveltePermissionInput): SveltePermissionStore;
/**
 * Creates a complete reactive Svelte/Seakit auth store bundle (`session`, `user`, `organization`, `createPermission`).
 */
export declare function createSvelteAuth(client: SeaAuthClient, options?: SvelteAuthOptions): SvelteAuthBundle;
//# sourceMappingURL=stores.d.ts.map