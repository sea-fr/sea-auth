import type { MaybePromise } from '../types/common';

/**
 * Declaration-mergeable interface allowing plugins to register strongly typed custom events
 * without modifying Core.
 *
 * @example
 * declare module 'sea-auth' {
 *   interface SeaAuthCustomEvents {
 *     'oauth:linked': { userId: string; provider: string };
 *   }
 * }
 */
export interface SeaAuthCustomEvents {}

/**
 * Built-in core lifecycle and security audit event map.
 */
export interface SeaAuthBuiltInEvents {
  'auth:init': { readonly timestamp: number; readonly version: string };
  'auth:ready': { readonly timestamp: number; readonly pluginCount: number; readonly routeCount: number };
  'auth:shutdown': { readonly timestamp: number };
  'plugin:registered': { readonly pluginId: string; readonly version: string; readonly timestamp: number };
  'plugin:init': { readonly pluginId: string; readonly durationMs: number; readonly timestamp: number };
  'plugin:destroy': { readonly pluginId: string; readonly timestamp: number };
  'plugin:error': {
    readonly pluginId: string;
    readonly hook: string;
    readonly error: unknown;
    readonly timestamp: number;
  };
  // Core authentication & security audit events
  'user:created': { readonly userId: string; readonly email: string; readonly timestamp: number };
  'user:updated': { readonly userId: string; readonly timestamp: number };
  'user:deleted': { readonly userId: string; readonly timestamp: number };
  'user:email_verified': { readonly userId: string; readonly email: string; readonly timestamp: number };
  'session:created': { readonly sessionId: string; readonly userId: string; readonly ipAddress?: string; readonly timestamp: number };
  'session:refreshed': { readonly sessionId: string; readonly userId: string; readonly timestamp: number };
  'session:rotated': { readonly sessionId: string; readonly userId: string; readonly timestamp: number };
  'session:revoked': { readonly sessionId: string; readonly userId: string; readonly reason: string; readonly timestamp: number };
  'security:login_failed': { readonly email: string; readonly reason: string; readonly ipAddress?: string; readonly attempts: number; readonly timestamp: number };
  'security:password_changed': { readonly userId: string; readonly revokedOtherSessions: number; readonly timestamp: number };
  'security:password_reset': { readonly userId: string; readonly revokedSessions: number; readonly timestamp: number };
  'security:rate_limited': { readonly action: string; readonly key: string; readonly retryAfterSeconds: number; readonly timestamp: number };
  'security:suspicious': { readonly reason: string; readonly userId?: string; readonly email?: string; readonly ipAddress?: string; readonly timestamp: number };
}

export type SeaAuthEventMap = SeaAuthBuiltInEvents & SeaAuthCustomEvents;

export type SeaAuthEventName = keyof SeaAuthEventMap & string;

export type SeaAuthEventListener<K extends SeaAuthEventName> = (
  payload: SeaAuthEventMap[K]
) => MaybePromise<void>;

export interface EventBusOptions {
  /**
   * Optional error handler invoked when an event listener throws.
   * Listener failures never propagate and break other listeners.
   */
  readonly onListenerError?: (eventName: string, error: unknown) => void;
}

export interface EmitResult {
  readonly delivered: number;
  readonly errors: readonly unknown[];
}

interface ListenerRecord {
  readonly fn: (payload: unknown) => MaybePromise<void>;
  readonly once: boolean;
}

/**
 * Strictly typed, error-isolated, zero-dependency event bus for Sea Auth Core and Plugins.
 */
export class SeaAuthEventBus {
  private readonly listeners = new Map<string, Set<ListenerRecord>>();
  private readonly onListenerError: ((eventName: string, error: unknown) => void) | undefined;
  private isHandlingErrorEvent = false;

  public constructor(options: EventBusOptions = {}) {
    this.onListenerError = options.onListenerError;
  }

  /**
   * Registers a persistent listener for `event` and returns an unsubscribe function.
   */
  public on<K extends SeaAuthEventName>(
    event: K,
    listener: SeaAuthEventListener<K>
  ): () => void {
    return this.addListener(event, listener as (payload: unknown) => MaybePromise<void>, false);
  }

  /**
   * Registers a one-time listener for `event` that automatically unsubscribes upon invocation.
   */
  public once<K extends SeaAuthEventName>(
    event: K,
    listener: SeaAuthEventListener<K>
  ): () => void {
    return this.addListener(event, listener as (payload: unknown) => MaybePromise<void>, true);
  }

  /**
   * Removes a specific listener from `event`.
   */
  public off<K extends SeaAuthEventName>(
    event: K,
    listener: SeaAuthEventListener<K>
  ): void {
    const bucket = this.listeners.get(event);
    if (!bucket) return;
    for (const record of bucket) {
      if (record.fn === (listener as unknown)) {
        bucket.delete(record);
      }
    }
    if (bucket.size === 0) {
      this.listeners.delete(event);
    }
  }

  /**
   * Emits an event to all registered listeners sequentially while isolating errors.
   */
  public async emit<K extends SeaAuthEventName>(
    event: K,
    payload: SeaAuthEventMap[K]
  ): Promise<EmitResult> {
    const bucket = this.listeners.get(event);
    if (!bucket || bucket.size === 0) {
      return { delivered: 0, errors: [] };
    }

    // Snapshot to protect iteration if listeners subscribe/unsubscribe during emit
    const snapshot = Array.from(bucket);
    let delivered = 0;
    const errors: unknown[] = [];

    for (const record of snapshot) {
      if (record.once) {
        bucket.delete(record);
      }
      try {
        await record.fn(payload);
        delivered += 1;
      } catch (err) {
        errors.push(err);
        this.reportListenerError(event, err);
      }
    }

    if (bucket.size === 0) {
      this.listeners.delete(event);
    }

    return { delivered, errors };
  }

  /**
   * Returns the active listener count for an event (or total across all events if omitted).
   */
  public listenerCount(event?: SeaAuthEventName): number {
    if (event !== undefined) {
      return this.listeners.get(event)?.size ?? 0;
    }
    let total = 0;
    for (const bucket of this.listeners.values()) {
      total += bucket.size;
    }
    return total;
  }

  /**
   * Clears all registered listeners (used during engine shutdown).
   */
  public clear(): void {
    this.listeners.clear();
  }

  private addListener(
    event: string,
    fn: (payload: unknown) => MaybePromise<void>,
    once: boolean
  ): () => void {
    let bucket = this.listeners.get(event);
    if (!bucket) {
      bucket = new Set<ListenerRecord>();
      this.listeners.set(event, bucket);
    }
    const record: ListenerRecord = { fn, once };
    bucket.add(record);

    return () => {
      const current = this.listeners.get(event);
      if (!current) return;
      current.delete(record);
      if (current.size === 0) {
        this.listeners.delete(event);
      }
    };
  }

  private reportListenerError(event: string, err: unknown): void {
    if (this.onListenerError) {
      try {
        this.onListenerError(event, err);
      } catch {
        // Swallow secondary error handler failures to guarantee isolation.
      }
    }

    // Prevent infinite recursion if a listener on `plugin:error` itself throws.
    if (event !== 'plugin:error' && !this.isHandlingErrorEvent) {
      this.isHandlingErrorEvent = true;
      void this.emit('plugin:error', {
        pluginId: 'event-bus',
        hook: `event:${event}`,
        error: err,
        timestamp: Date.now(),
      }).finally(() => {
        this.isHandlingErrorEvent = false;
      });
    }
  }
}

export function createEventBus(options?: EventBusOptions): SeaAuthEventBus {
  return new SeaAuthEventBus(options);
}
