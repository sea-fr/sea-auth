import type { ResolvedSeaAuthConfig } from '../config/config';
import type { SeaAuthEventBus } from '../events/event-bus';
import type {
  AuthRequestContext,
  DeepReadonly,
  HttpMethod,
  MaybePromise,
  SeaAuthLogger,
} from '../types/common';

export interface PluginRouteDefinition {
  readonly method: HttpMethod;
  /** Route path relative to `config.basePath` (e.g., "/oauth/google/callback"). */
  readonly path: string;
  readonly requireAuth?: boolean;
  readonly description?: string;
  readonly handler: (
    requestCtx: AuthRequestContext,
    pluginCtx: PluginContext
  ) => MaybePromise<Response>;
}

export interface RegisteredPluginRoute extends PluginRouteDefinition {
  readonly pluginId: string;
  /** Fully resolved path combining `config.basePath` + normalized `path`. */
  readonly fullPath: string;
}

export interface PluginActionContext {
  readonly action: string;
  readonly input: Readonly<Record<string, unknown>>;
  readonly request?: AuthRequestContext;
}

export interface PluginContext {
  readonly coreVersion: string;
  readonly config: DeepReadonly<ResolvedSeaAuthConfig>;
  readonly events: SeaAuthEventBus;
  readonly logger: SeaAuthLogger;
  readonly getExtension: <T = unknown>(pluginId: string) => T | undefined;
}

export interface PluginLifecycleHooks {
  /** Invoked in topological dependency order during `auth.init()`. Errors abort boot. */
  readonly onInit?: (ctx: PluginContext) => MaybePromise<void>;
  /** Invoked after all plugins have initialized successfully. */
  readonly onReady?: (ctx: PluginContext) => MaybePromise<void>;
  /** Isolated runtime hook before a request is dispatched. Can short-circuit with a Response. */
  readonly onRequest?: (
    requestCtx: AuthRequestContext,
    ctx: PluginContext
  ) => MaybePromise<Response | void>;
  /** Isolated runtime hook before an auth action executes. */
  readonly onBeforeAction?: (
    actionCtx: PluginActionContext,
    ctx: PluginContext
  ) => MaybePromise<void>;
  /** Isolated runtime hook after an auth action executes. */
  readonly onAfterAction?: (
    actionCtx: PluginActionContext,
    result: unknown,
    ctx: PluginContext
  ) => MaybePromise<void>;
  /** Isolated error observer hook. */
  readonly onError?: (error: unknown, ctx: PluginContext) => MaybePromise<void>;
  /** Invoked in strict reverse topological order (LIFO) during `auth.destroy()`. */
  readonly onDestroy?: (ctx: PluginContext) => MaybePromise<void>;
}

/**
 * Contract for all Sea Auth plugins.
 */
export interface SeaAuthPlugin<
  TId extends string = string,
  TOptions = unknown,
  TExtension extends Record<string, unknown> = Record<string, unknown>,
> {
  readonly id: TId;
  readonly version: string;
  /** Semver compatibility range against `sea-auth` core (e.g., "^0.1.0"). */
  readonly coreVersion?: string;
  /** Plugin IDs that MUST be registered and initialized before this plugin. */
  readonly dependencies?: readonly string[];
  /** Plugin IDs that CANNOT be co-registered with this plugin. */
  readonly conflicts?: readonly string[];
  readonly options?: TOptions;
  readonly routes?: readonly PluginRouteDefinition[];
  /** Optional configuration validation hook executed before `onInit`. */
  readonly validateConfig?: (
    options: TOptions,
    config: DeepReadonly<ResolvedSeaAuthConfig>
  ) => void;
  /** Optional type-safe API extension exposed via `engine.getExtension(plugin.id)`. */
  readonly extend?: (ctx: PluginContext) => TExtension;
  readonly hooks?: PluginLifecycleHooks;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type AnySeaAuthPlugin = SeaAuthPlugin<string, any, any>;

/**
 * Ergonomic helper for authoring strictly typed Sea Auth plugins with full IntelliSense.
 */
export function definePlugin<
  const TId extends string,
  TOptions = undefined,
  TExtension extends Record<string, unknown> = Record<string, unknown>,
>(
  plugin: SeaAuthPlugin<TId, TOptions, TExtension>
): SeaAuthPlugin<TId, TOptions, TExtension> {
  return plugin;
}
