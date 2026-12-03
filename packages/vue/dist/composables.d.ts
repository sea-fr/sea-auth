import type { SeaAuthClient } from '@sea-auth/client';
import type { VuePermissionInput, VuePluginLike, VueRuntimeHooks, VueSeaAuthInstance, VueSeaAuthOptions, VueUseOrganizationResult, VueUsePermissionResult, VueUseSessionResult, VueUseUserResult } from './types';
export declare const SEA_AUTH_INJECTION_KEY: unique symbol;
/**
 * Creates a Vue reactive Sea Auth instance backing all composables (`useSession`, `useUser`, `useOrganization`, `usePermission`).
 */
export declare function createVueSeaAuth(options: VueSeaAuthOptions): VueSeaAuthInstance;
/**
 * Vue 3 `app.use()` plugin installer that registers `SEA_AUTH_INJECTION_KEY` and `$seaAuth`.
 */
export declare function createSeaAuthPlugin(options: VueSeaAuthOptions): VuePluginLike;
/**
 * Provides a Sea Auth instance inside Vue `setup()`, Nuxt plugins, or SSR setup scopes.
 */
export declare function provideSeaAuth(client: SeaAuthClient, options?: Omit<VueSeaAuthOptions, 'client'>): VueSeaAuthInstance;
/**
 * Runs a function with a scoped `VueSeaAuthInstance` (ideal for SSR requests and unit tests).
 */
export declare function runWithSeaAuth<T>(instance: VueSeaAuthInstance, fn: () => T): T;
export declare function useSeaAuth(override?: VueSeaAuthInstance | SeaAuthClient, vueHooks?: VueRuntimeHooks): VueSeaAuthInstance;
export declare function useSession(override?: VueSeaAuthInstance | SeaAuthClient, vueHooks?: VueRuntimeHooks): VueUseSessionResult;
export declare function useUser(override?: VueSeaAuthInstance | SeaAuthClient, vueHooks?: VueRuntimeHooks): VueUseUserResult;
export declare function useOrganization(override?: VueSeaAuthInstance | SeaAuthClient, vueHooks?: VueRuntimeHooks): VueUseOrganizationResult;
export declare function usePermission(input: VuePermissionInput, override?: VueSeaAuthInstance | SeaAuthClient, vueHooks?: VueRuntimeHooks): VueUsePermissionResult;
//# sourceMappingURL=composables.d.ts.map