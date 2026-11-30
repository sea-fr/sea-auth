import type { ResolvedSeaAuthConfig } from '../config/config';
import { SeaAuthPluginError } from '../errors/sea-auth-error';
import type { SeaAuthEventBus } from '../events/event-bus';
import type {
  AuthRequestContext,
  DeepReadonly,
  HttpMethod,
  SeaAuthLogger,
} from '../types/common';
import { parseSemver, satisfiesSemverRange } from './semver';
import type {
  AnySeaAuthPlugin,
  PluginActionContext,
  PluginContext,
  RegisteredPluginRoute,
} from './types';

const PLUGIN_ID_REGEX = /^[a-z0-9][a-z0-9._-]{0,63}$/;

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

function normalizeRoutePath(basePath: string, routePath: string): string {
  const trimmed = routePath.trim();
  if (trimmed.length === 0 || !trimmed.startsWith('/') || trimmed.includes('..') || /\s/.test(trimmed)) {
    throw new SeaAuthPluginError(
      'PLUGIN_INVALID',
      `Invalid plugin route path "${routePath}". Paths must start with "/" and contain no whitespace or traversal segments.`
    );
  }
  const cleanSub = trimmed === '/' ? '' : trimmed.replace(/\/+$/, '');
  const combined = `${basePath === '/' ? '' : basePath}${cleanSub}`;
  return combined.length === 0 ? '/' : combined.replace(/\/{2,}/g, '/');
}

/**
 * Deterministic, error-isolated Plugin Manager for Sea Auth.
 * Handles registration, dependency resolution (Kahn's algorithm), circular dependency detection,
 * conflict checks, semver core compatibility, route collision protection, isolated runtime hooks,
 * and LIFO graceful teardown.
 */
export class PluginManager {
  private readonly coreVersion: string;
  private readonly config: DeepReadonly<ResolvedSeaAuthConfig>;
  private readonly events: SeaAuthEventBus;
  private readonly logger: SeaAuthLogger;

  private readonly registry = new Map<string, AnySeaAuthPlugin>();
  private readonly registrationOrder: string[] = [];
  private orderedPlugins: AnySeaAuthPlugin[] = [];
  private readonly initializedIds = new Set<string>();
  private readonly extensions = new Map<string, unknown>();
  private readonly routes = new Map<string, RegisteredPluginRoute>();
  private locked = false;

  public constructor(options: PluginManagerOptions) {
    this.coreVersion = options.coreVersion;
    this.config = options.config;
    this.events = options.events;
    this.logger = options.logger;
  }

  /**
   * Registers a plugin before initialization.
   * Performs structural validation, duplicate checks, semver core compatibility, and route collision checks.
   */
  public register(plugin: AnySeaAuthPlugin): void {
    if (this.locked) {
      throw new SeaAuthPluginError(
        'PLUGIN_INVALID',
        `Cannot register plugin "${plugin?.id ?? 'unknown'}" after the engine has started initializing.`,
        { pluginId: plugin?.id }
      );
    }

    if (!plugin || typeof plugin !== 'object') {
      throw new SeaAuthPluginError('PLUGIN_INVALID', 'Plugin definition must be a non-null object.');
    }

    if (typeof plugin.id !== 'string' || !PLUGIN_ID_REGEX.test(plugin.id)) {
      throw new SeaAuthPluginError(
        'PLUGIN_INVALID',
        `Invalid plugin id "${String(plugin.id)}". Must match ${PLUGIN_ID_REGEX.source}.`
      );
    }

    if (typeof plugin.version !== 'string' || parseSemver(plugin.version) === null) {
      throw new SeaAuthPluginError(
        'PLUGIN_INVALID',
        `Plugin "${plugin.id}" must declare a valid semantic version (received "${String(plugin.version)}").`,
        { pluginId: plugin.id }
      );
    }

    if (this.registry.has(plugin.id)) {
      throw new SeaAuthPluginError(
        'PLUGIN_ALREADY_REGISTERED',
        `Plugin "${plugin.id}" is already registered.`,
        { pluginId: plugin.id }
      );
    }

    if (plugin.coreVersion !== undefined && !satisfiesSemverRange(this.coreVersion, plugin.coreVersion)) {
      throw new SeaAuthPluginError(
        'PLUGIN_INCOMPATIBLE_CORE',
        `Plugin "${plugin.id}@${plugin.version}" requires sea-auth "${plugin.coreVersion}", but current core version is "${this.coreVersion}".`,
        { pluginId: plugin.id }
      );
    }

    // Validate plugin routes and reject collisions before committing registration
    const pendingRoutes: Array<{ key: string; record: RegisteredPluginRoute }> = [];
    if (plugin.routes) {
      for (const route of plugin.routes) {
        const fullPath = normalizeRoutePath(this.config.basePath, route.path);
        const routeKey = `${route.method}:${fullPath}`;
        const existing = this.routes.get(routeKey);
        if (existing) {
          throw new SeaAuthPluginError(
            'PLUGIN_ROUTE_COLLISION',
            `Plugin "${plugin.id}" cannot register route "${route.method} ${fullPath}" because it is already registered by plugin "${existing.pluginId}".`,
            { pluginId: plugin.id, details: { method: route.method, fullPath, existingPluginId: existing.pluginId } }
          );
        }
        if (pendingRoutes.some((item) => item.key === routeKey)) {
          throw new SeaAuthPluginError(
            'PLUGIN_ROUTE_COLLISION',
            `Plugin "${plugin.id}" declares duplicate route "${route.method} ${fullPath}".`,
            { pluginId: plugin.id }
          );
        }
        pendingRoutes.push({
          key: routeKey,
          record: Object.freeze({
            ...route,
            pluginId: plugin.id,
            fullPath,
          }),
        });
      }
    }

    this.registry.set(plugin.id, plugin);
    this.registrationOrder.push(plugin.id);
    for (const item of pendingRoutes) {
      this.routes.set(item.key, item.record);
    }

    void this.events.emit('plugin:registered', {
      pluginId: plugin.id,
      version: plugin.version,
      timestamp: Date.now(),
    });
  }

  /**
   * Resolves dependency graph, validates conflicts & plugin configs, builds extensions,
   * and executes `onInit` + `onReady` in deterministic topological order.
   */
  public async initAll(): Promise<void> {
    this.locked = true;
    this.validateGraphIntegrity();
    this.orderedPlugins = this.computeTopologicalOrder();

    const ctx = this.createPluginContext();

    // Validate all plugin configs up front before running any side-effecting init hook
    for (const plugin of this.orderedPlugins) {
      if (plugin.validateConfig) {
        try {
          plugin.validateConfig(plugin.options, this.config);
        } catch (err) {
          if (err instanceof SeaAuthPluginError) {
            throw err;
          }
          throw new SeaAuthPluginError(
            'PLUGIN_INIT_FAILED',
            `Configuration validation failed for plugin "${plugin.id}".`,
            { pluginId: plugin.id, cause: err }
          );
        }
      }
    }

    // Initialize in dependency order
    for (const plugin of this.orderedPlugins) {
      const startedAt = Date.now();
      try {
        if (plugin.extend) {
          const ext = plugin.extend(ctx);
          this.extensions.set(plugin.id, ext);
        }
        if (plugin.hooks?.onInit) {
          await plugin.hooks.onInit(ctx);
        }
        this.initializedIds.add(plugin.id);
        await this.events.emit('plugin:init', {
          pluginId: plugin.id,
          durationMs: Date.now() - startedAt,
          timestamp: Date.now(),
        });
      } catch (err) {
        await this.events.emit('plugin:error', {
          pluginId: plugin.id,
          hook: 'onInit',
          error: err,
          timestamp: Date.now(),
        });
        // Clean up already-initialized plugins on boot failure
        await this.destroyAll();
        if (err instanceof SeaAuthPluginError) {
          throw err;
        }
        throw new SeaAuthPluginError(
          'PLUGIN_INIT_FAILED',
          `Initialization failed for plugin "${plugin.id}".`,
          { pluginId: plugin.id, cause: err }
        );
      }
    }

    // Notify onReady sequentially (isolated errors logged & emitted)
    for (const plugin of this.orderedPlugins) {
      if (!plugin.hooks?.onReady) continue;
      try {
        await plugin.hooks.onReady(ctx);
      } catch (err) {
        await this.isolateHookError(plugin.id, 'onReady', err);
      }
    }
  }

  /**
   * Executes isolated `onRequest` hooks in topological order.
   * Returns the first `Response` returned by a plugin, or `undefined` to continue.
   */
  public async runOnRequest(requestCtx: AuthRequestContext): Promise<Response | undefined> {
    const ctx = this.createPluginContext();
    for (const plugin of this.orderedPlugins) {
      if (!plugin.hooks?.onRequest) continue;
      try {
        const result = await plugin.hooks.onRequest(requestCtx, ctx);
        if (result instanceof Response) {
          return result;
        }
      } catch (err) {
        await this.isolateHookError(plugin.id, 'onRequest', err);
      }
    }
    return undefined;
  }

  /**
   * Executes isolated `onBeforeAction` hooks in topological order.
   */
  public async runOnBeforeAction(actionCtx: PluginActionContext): Promise<void> {
    const ctx = this.createPluginContext();
    for (const plugin of this.orderedPlugins) {
      if (!plugin.hooks?.onBeforeAction) continue;
      try {
        await plugin.hooks.onBeforeAction(actionCtx, ctx);
      } catch (err) {
        await this.isolateHookError(plugin.id, 'onBeforeAction', err);
      }
    }
  }

  /**
   * Executes isolated `onAfterAction` hooks in topological order.
   */
  public async runOnAfterAction(actionCtx: PluginActionContext, result: unknown): Promise<void> {
    const ctx = this.createPluginContext();
    for (const plugin of this.orderedPlugins) {
      if (!plugin.hooks?.onAfterAction) continue;
      try {
        await plugin.hooks.onAfterAction(actionCtx, result, ctx);
      } catch (err) {
        await this.isolateHookError(plugin.id, 'onAfterAction', err);
      }
    }
  }

  /**
   * Notifies isolated `onError` hooks.
   */
  public async runOnError(error: unknown): Promise<void> {
    const ctx = this.createPluginContext();
    for (const plugin of this.orderedPlugins) {
      if (!plugin.hooks?.onError) continue;
      try {
        await plugin.hooks.onError(error, ctx);
      } catch (err) {
        await this.isolateHookError(plugin.id, 'onError', err);
      }
    }
  }

  /**
   * Tears down initialized plugins in strict reverse topological order (LIFO).
   * Guarantees every initialized plugin gets cleaned up even if one throws.
   */
  public async destroyAll(): Promise<readonly { readonly pluginId: string; readonly error: unknown }[]> {
    const ctx = this.createPluginContext();
    const teardownErrors: Array<{ readonly pluginId: string; readonly error: unknown }> = [];
    const reverseOrder = [...this.orderedPlugins].reverse();

    for (const plugin of reverseOrder) {
      if (!this.initializedIds.has(plugin.id)) continue;
      try {
        if (plugin.hooks?.onDestroy) {
          await plugin.hooks.onDestroy(ctx);
        }
        await this.events.emit('plugin:destroy', {
          pluginId: plugin.id,
          timestamp: Date.now(),
        });
      } catch (err) {
        teardownErrors.push({ pluginId: plugin.id, error: err });
        await this.isolateHookError(plugin.id, 'onDestroy', err);
      } finally {
        this.initializedIds.delete(plugin.id);
      }
    }

    this.extensions.clear();
    return teardownErrors;
  }

  public getExtension<T = unknown>(pluginId: string): T | undefined {
    return this.extensions.get(pluginId) as T | undefined;
  }

  public getPlugin(pluginId: string): AnySeaAuthPlugin | undefined {
    return this.registry.get(pluginId);
  }

  public hasPlugin(pluginId: string): boolean {
    return this.registry.has(pluginId);
  }

  public getInitOrder(): readonly string[] {
    return this.orderedPlugins.map((p) => p.id);
  }

  public getRoutes(): readonly RegisteredPluginRoute[] {
    return Array.from(this.routes.values());
  }

  public matchRoute(method: HttpMethod, pathname: string): RegisteredPluginRoute | undefined {
    const cleanPath = pathname.length > 1 ? pathname.replace(/\/+$/, '') : pathname;
    return this.routes.get(`${method}:${cleanPath}`);
  }

  public getSummaries(): readonly PluginSummary[] {
    const list = this.orderedPlugins.length > 0
      ? this.orderedPlugins
      : this.registrationOrder.map((id) => this.registry.get(id)!);

    return list.map((plugin) => ({
      id: plugin.id,
      version: plugin.version,
      dependencies: [...(plugin.dependencies ?? [])],
      routeCount: plugin.routes?.length ?? 0,
      initialized: this.initializedIds.has(plugin.id),
    }));
  }

  private createPluginContext(): PluginContext {
    return Object.freeze({
      coreVersion: this.coreVersion,
      config: this.config,
      events: this.events,
      logger: this.logger,
      getExtension: <T = unknown>(pluginId: string) => this.getExtension<T>(pluginId),
    });
  }

  private validateGraphIntegrity(): void {
    for (const plugin of this.registry.values()) {
      if (plugin.dependencies) {
        for (const depId of plugin.dependencies) {
          if (depId === plugin.id) {
            throw new SeaAuthPluginError(
              'PLUGIN_CIRCULAR_DEPENDENCY',
              `Plugin "${plugin.id}" cannot depend on itself (${plugin.id} -> ${plugin.id}).`,
              { pluginId: plugin.id }
            );
          }
          if (!this.registry.has(depId)) {
            throw new SeaAuthPluginError(
              'PLUGIN_MISSING_DEPENDENCY',
              `Plugin "${plugin.id}" requires missing dependency "${depId}".`,
              { pluginId: plugin.id, details: { missingDependency: depId } }
            );
          }
        }
      }

      if (plugin.conflicts) {
        for (const conflictId of plugin.conflicts) {
          if (this.registry.has(conflictId)) {
            throw new SeaAuthPluginError(
              'PLUGIN_CONFLICT',
              `Plugin "${plugin.id}" conflicts with registered plugin "${conflictId}".`,
              { pluginId: plugin.id, details: { conflictId } }
            );
          }
        }
      }
    }
  }

  /**
   * Kahn's algorithm for deterministic topological ordering with explicit cycle reporting.
   */
  private computeTopologicalOrder(): AnySeaAuthPlugin[] {
    const inDegree = new Map<string, number>();
    const dependents = new Map<string, string[]>();

    for (const id of this.registrationOrder) {
      inDegree.set(id, 0);
      dependents.set(id, []);
    }

    for (const id of this.registrationOrder) {
      const plugin = this.registry.get(id)!;
      const deps = new Set(plugin.dependencies ?? []);
      inDegree.set(id, deps.size);
      for (const depId of deps) {
        dependents.get(depId)!.push(id);
      }
    }

    const queue: string[] = [];
    for (const id of this.registrationOrder) {
      if (inDegree.get(id) === 0) {
        queue.push(id);
      }
    }

    const sorted: AnySeaAuthPlugin[] = [];
    while (queue.length > 0) {
      const currentId = queue.shift()!;
      sorted.push(this.registry.get(currentId)!);
      for (const nextId of dependents.get(currentId) ?? []) {
        const nextDegree = (inDegree.get(nextId) ?? 1) - 1;
        inDegree.set(nextId, nextDegree);
        if (nextDegree === 0) {
          queue.push(nextId);
        }
      }
    }

    if (sorted.length !== this.registry.size) {
      const cycle = this.findCyclePath();
      throw new SeaAuthPluginError(
        'PLUGIN_CIRCULAR_DEPENDENCY',
        `Circular plugin dependency detected: ${cycle.join(' -> ')}.`,
        { details: { cycle } }
      );
    }

    return sorted;
  }

  private findCyclePath(): string[] {
    const state = new Map<string, 'unvisited' | 'visiting' | 'visited'>();
    const stack: string[] = [];

    const dfs = (id: string): string[] | null => {
      state.set(id, 'visiting');
      stack.push(id);

      const plugin = this.registry.get(id);
      for (const depId of plugin?.dependencies ?? []) {
        const depState = state.get(depId) ?? 'unvisited';
        if (depState === 'visiting') {
          const cycleStart = stack.indexOf(depId);
          return [...stack.slice(cycleStart), depId];
        }
        if (depState === 'unvisited') {
          const found = dfs(depId);
          if (found) return found;
        }
      }

      stack.pop();
      state.set(id, 'visited');
      return null;
    };

    for (const id of this.registrationOrder) {
      if ((state.get(id) ?? 'unvisited') === 'unvisited') {
        const found = dfs(id);
        if (found) return found;
      }
    }

    return Array.from(this.registry.keys());
  }

  private async isolateHookError(pluginId: string, hook: string, error: unknown): Promise<void> {
    this.logger.error(`Isolated plugin hook error in "${pluginId}.${hook}"`, {
      pluginId,
      hook,
      message: error instanceof Error ? error.message : String(error),
    });
    await this.events.emit('plugin:error', {
      pluginId,
      hook,
      error,
      timestamp: Date.now(),
    });
  }
}
