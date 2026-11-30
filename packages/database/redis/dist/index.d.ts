import type { CoreDatabaseAdapter, MaybePromise, RateLimitStore, SessionRepository } from 'sea-auth';
/**
 * Minimal Redis command interface satisfied by `ioredis`, `node-redis` adapters,
 * and Upstash HTTP Redis clients.
 */
export interface RedisClientLike {
    get(key: string): MaybePromise<string | null>;
    set(key: string, value: string, options?: {
        EX?: number;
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
export interface RedisStoreOptions {
    /** Key prefix for namespace isolation. Default: "sea_auth:". */
    readonly keyPrefix?: string;
}
/**
 * Creates a Redis-backed `SessionRepository` with automatic key TTLs and per-user session sets
 * for fast single-session lookup, token rotation, multi-device listing, and bulk revocation.
 */
export declare function createRedisSessionRepository(redis: RedisClientLike, options?: RedisStoreOptions): SessionRepository;
/**
 * Creates a distributed Redis-backed `RateLimitStore` safe for multi-instance production deployments.
 */
export declare function createRedisRateLimitStore(redis: RedisClientLike, options?: RedisStoreOptions): RateLimitStore;
/**
 * Wraps a durable primary adapter (PostgreSQL, MySQL, SQLite, or MongoDB) with Redis
 * for high-throughput session storage & revocation while keeping users and verification tokens
 * in the primary database.
 */
export declare function createHybridRedisAdapter(primary: CoreDatabaseAdapter, redis: RedisClientLike, options?: RedisStoreOptions): CoreDatabaseAdapter;
//# sourceMappingURL=index.d.ts.map