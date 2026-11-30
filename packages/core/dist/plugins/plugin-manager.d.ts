import type { ResolvedSeaAuthConfig } from '../config/config';
import type { SeaAuthEventBus } from '../events/event-bus';
import type { AuthRequestContext, DeepReadonly, HttpMethod, SeaAuthLogger } from '../types/common';
import type { AnySeaAuthPlugin, PluginActionContext, RegisteredPluginRoute } from './types';
export interface PluginManagerOptions {
    readonly coreVersion: string;
    readonly config: DeepReadonly<ResolvedSeaAuthConfig>;
    readonly events: SeaAuthEventBus;
    readonly logger: SeaAuthLogger;
}
export interface PluginSummary {
    readonly id: string;
    readonly version: string;
    readonly dependencies: readonly string[];
    readonly routeCount: number;
    readonly initialized: boolean;
}
/**
 * Deterministic, error-isolated Plugin Manager for Sea Auth.
 * Handles registration, dependency resolution (Kahn's algorithm), circular dependency detection,
 * conflict checks, semver core compatibility, route collision protection, isolated runtime hooks,
 * and LIFO graceful teardown.
 */
export declare class PluginManager {
    private readonly coreVersion;
    private readonly config;
    private readonly events;
    private readonly logger;
    private readonly registry;
    private readonly registrationOrder;
    private orderedPlugins;
    private readonly initializedIds;
    private readonly extensions;
    private readonly routes;
    private locked;
    constructor(options: PluginManagerOptions);
    /**
     * Registers a plugin before initialization.
     * Performs structural validation, duplicate checks, semver core compatibility, and route collision checks.
     */
    register(plugin: AnySeaAuthPlugin): void;
    /**
     * Resolves dependency graph, validates conflicts & plugin configs, builds extensions,
     * and executes `onInit` + `onReady` in deterministic topological order.
     */
    initAll(): Promise<void>;
    /**
     * Executes isolated `onRequest` hooks in topological order.
     * Returns the first `Response` returned by a plugin, or `undefined` to continue.
     */
    runOnRequest(requestCtx: AuthRequestContext): Promise<Response | undefined>;
    /**
     * Executes isolated `onBeforeAction` hooks in topological order.
     */
    runOnBeforeAction(actionCtx: PluginActionContext): Promise<void>;
    /**
     * Executes isolated `onAfterAction` hooks in topological order.
     */
    runOnAfterAction(actionCtx: PluginActionContext, result: unknown): Promise<void>;
    /**
     * Notifies isolated `onError` hooks.
     */
    runOnError(error: unknown): Promise<void>;
    /**
     * Tears down initialized plugins in strict reverse topological order (LIFO).
     * Guarantees every initialized plugin gets cleaned up even if one throws.
     */
    destroyAll(): Promise<readonly {
        readonly pluginId: string;
        readonly error: unknown;
    }[]>;
    getExtension<T = unknown>(pluginId: string): T | undefined;
    getPlugin(pluginId: string): AnySeaAuthPlugin | undefined;
    hasPlugin(pluginId: string): boolean;
    getInitOrder(): readonly string[];
    getRoutes(): readonly RegisteredPluginRoute[];
    matchRoute(method: HttpMethod, pathname: string): RegisteredPluginRoute | undefined;
    getSummaries(): readonly PluginSummary[];
    private createPluginContext;
    private validateGraphIntegrity;
    /**
     * Kahn's algorithm for deterministic topological ordering with explicit cycle reporting.
     */
    private computeTopologicalOrder;
    private findCyclePath;
    private isolateHookError;
}
//# sourceMappingURL=plugin-manager.d.ts.map