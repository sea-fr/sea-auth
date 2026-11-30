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
export interface SeaAuthCustomEvents {
}
/**
 * Built-in core lifecycle and security audit event map.
 */
export interface SeaAuthBuiltInEvents {
    'auth:init': {
        readonly timestamp: number;
        readonly version: string;
    };
    'auth:ready': {
        readonly timestamp: number;
        readonly pluginCount: number;
        readonly routeCount: number;
    };
    'auth:shutdown': {
        readonly timestamp: number;
    };
    'plugin:registered': {
        readonly pluginId: string;
        readonly version: string;
        readonly timestamp: number;
    };
    'plugin:init': {
        readonly pluginId: string;
        readonly durationMs: number;
        readonly timestamp: number;
    };
    'plugin:destroy': {
        readonly pluginId: string;
        readonly timestamp: number;
    };
    'plugin:error': {
        readonly pluginId: string;
        readonly hook: string;
        readonly error: unknown;
        readonly timestamp: number;
    };
    'user:created': {
        readonly userId: string;
        readonly email: string;
        readonly timestamp: number;
    };
    'user:updated': {
        readonly userId: string;
        readonly timestamp: number;
    };
    'user:deleted': {
        readonly userId: string;
        readonly timestamp: number;
    };
    'user:email_verified': {
        readonly userId: string;
        readonly email: string;
        readonly timestamp: number;
    };
    'session:created': {
        readonly sessionId: string;
        readonly userId: string;
        readonly ipAddress?: string;
        readonly timestamp: number;
    };
    'session:refreshed': {
        readonly sessionId: string;
        readonly userId: string;
        readonly timestamp: number;
    };
    'session:rotated': {
        readonly sessionId: string;
        readonly userId: string;
        readonly timestamp: number;
    };
    'session:revoked': {
        readonly sessionId: string;
        readonly userId: string;
        readonly reason: string;
        readonly timestamp: number;
    };
    'security:login_failed': {
        readonly email: string;
        readonly reason: string;
        readonly ipAddress?: string;
        readonly attempts: number;
        readonly timestamp: number;
    };
    'security:password_changed': {
        readonly userId: string;
        readonly revokedOtherSessions: number;
        readonly timestamp: number;
    };
    'security:password_reset': {
        readonly userId: string;
        readonly revokedSessions: number;
        readonly timestamp: number;
    };
    'security:rate_limited': {
        readonly action: string;
        readonly key: string;
        readonly retryAfterSeconds: number;
        readonly timestamp: number;
    };
    'security:suspicious': {
        readonly reason: string;
        readonly userId?: string;
        readonly email?: string;
        readonly ipAddress?: string;
        readonly timestamp: number;
    };
}
export type SeaAuthEventMap = SeaAuthBuiltInEvents & SeaAuthCustomEvents;
export type SeaAuthEventName = keyof SeaAuthEventMap & string;
export type SeaAuthEventListener<K extends SeaAuthEventName> = (payload: SeaAuthEventMap[K]) => MaybePromise<void>;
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
/**
 * Strictly typed, error-isolated, zero-dependency event bus for Sea Auth Core and Plugins.
 */
export declare class SeaAuthEventBus {
    private readonly listeners;
    private readonly onListenerError;
    private isHandlingErrorEvent;
    constructor(options?: EventBusOptions);
    /**
     * Registers a persistent listener for `event` and returns an unsubscribe function.
     */
    on<K extends SeaAuthEventName>(event: K, listener: SeaAuthEventListener<K>): () => void;
    /**
     * Registers a one-time listener for `event` that automatically unsubscribes upon invocation.
     */
    once<K extends SeaAuthEventName>(event: K, listener: SeaAuthEventListener<K>): () => void;
    /**
     * Removes a specific listener from `event`.
     */
    off<K extends SeaAuthEventName>(event: K, listener: SeaAuthEventListener<K>): void;
    /**
     * Emits an event to all registered listeners sequentially while isolating errors.
     */
    emit<K extends SeaAuthEventName>(event: K, payload: SeaAuthEventMap[K]): Promise<EmitResult>;
    /**
     * Returns the active listener count for an event (or total across all events if omitted).
     */
    listenerCount(event?: SeaAuthEventName): number;
    /**
     * Clears all registered listeners (used during engine shutdown).
     */
    clear(): void;
    private addListener;
    private reportListenerError;
}
export declare function createEventBus(options?: EventBusOptions): SeaAuthEventBus;
//# sourceMappingURL=event-bus.d.ts.map