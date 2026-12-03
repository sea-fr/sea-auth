import { type CoreDatabaseAdapter, type MaybePromise, type RateLimitStore, type SessionRepository } from 'sea-auth';
export interface UpstashClientConfig {
    /** Upstash Redis REST URL (`https://...upstash.io`). */
    readonly url: string;
    /** Upstash Redis REST Bearer token. */
    readonly token: string;
    /** Custom Fetch implementation (defaults to `globalThis.fetch`). */
    readonly fetch?: typeof fetch;
    /** Additional request headers merged on every Upstash REST call. */
    readonly headers?: Readonly<Record<string, string>>;
    /** Allow `http://` only for loopback local testing (`localhost` / `127.0.0.1`). Default: false. */
    readonly allowLocalhostHttp?: boolean;
}
export interface UpstashStoreOptions {
    /** Key prefix for namespace isolation. Default: `"sea_auth:"`. */
    readonly keyPrefix?: string;
}
/**
 * Edge-safe Redis command interface implemented by `createUpstashRedisClient()`
 * and compatible with `@sea-auth/redis` (`RedisClientLike`) and `@upstash/redis`.
 */
export interface UpstashRedisClientLike {
    get(key: string): MaybePromise<string | null>;
    set(key: string, value: string, options?: {
        EX?: number;
        ex?: number;
    }): MaybePromise<unknown>;
    del(...keys: string[]): MaybePromise<number>;
    incr(key: string): MaybePromise<number>;
    expire(key: string, seconds: number): MaybePromise<number | boolean>;
    ttl(key: string): MaybePromise<number>;
    sadd(key: string, ...members: string[]): MaybePromise<number>;
    srem(key: string, ...members: string[]): MaybePromise<number>;
    smembers(key: string): MaybePromise<string[]>;
    ping?(): MaybePromise<string>;
}
export interface UpstashRedisClient extends UpstashRedisClientLike {
    command<T = unknown>(parts: readonly (string | number)[]): Promise<T>;
    pipeline(commands: readonly (readonly (string | number)[])[]): Promise<readonly unknown[]>;
}
/**
 * Creates a lightweight, zero-dependency Web Standard `fetch` client for the Upstash Redis REST API.
 */
export declare function createUpstashRedisClient(config: UpstashClientConfig): UpstashRedisClient;
/**
 * Creates an Upstash Redis-backed `SessionRepository` using HTTPS REST calls
 * with automatic key TTLs and per-user active session tracking.
 */
export declare function createUpstashSessionRepository(redis: UpstashRedisClientLike, options?: UpstashStoreOptions): SessionRepository;
/**
 * Creates a distributed Upstash Redis-backed `RateLimitStore` safe for Edge Workers
 * and multi-region serverless functions.
 */
export declare function createUpstashRateLimitStore(redis: UpstashRedisClientLike, options?: UpstashStoreOptions): RateLimitStore;
/**
 * Wraps any durable primary adapter (`@sea-auth/d1`, `@sea-auth/libsql`, `@sea-auth/postgres`,
 * `@sea-auth/drizzle`, etc.) with Upstash Redis HTTP REST for globally fast session reads
 * while keeping users and verification tokens in the primary database.
 */
export declare function createHybridUpstashAdapter(primary: CoreDatabaseAdapter, redis: UpstashRedisClientLike, options?: UpstashStoreOptions): CoreDatabaseAdapter;
//# sourceMappingURL=index.d.ts.map