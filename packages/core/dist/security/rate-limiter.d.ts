import type { MaybePromise } from '../types/common';
export interface RateLimitHitResult {
    readonly allowed: boolean;
    readonly count: number;
    readonly remaining: number;
    readonly retryAfterSeconds: number;
}
export interface RateLimitStore {
    increment(key: string, windowSeconds: number, maxRequests: number): MaybePromise<RateLimitHitResult>;
    reset(key: string): MaybePromise<void>;
}
/**
 * Default in-memory rate limit store with bounded automatic pruning of expired buckets.
 * For multi-instance production deployments, supply a Redis-backed RateLimitStore (Phase 3).
 */
export declare class MemoryRateLimitStore implements RateLimitStore {
    private readonly buckets;
    private readonly maxKeys;
    constructor(maxKeys?: number);
    increment(key: string, windowSeconds: number, maxRequests: number): RateLimitHitResult;
    reset(key: string): void;
    private pruneExpired;
}
export interface LockoutPolicy {
    readonly enabled: boolean;
    /** Consecutive failures from the same (email, ip) pair before cooldown activates. Default: 5. */
    readonly maxFailedAttempts: number;
    /** Base cooldown duration in seconds (doubles exponentially per tier). Default: 60s. */
    readonly baseLockoutSeconds: number;
    /** Upper bound on progressive cooldown. Default: 900s (15m). */
    readonly maxLockoutSeconds: number;
    /** Failures across distinct IPs for one email that trigger a suspicious-activity audit event. Default: 15. */
    readonly suspiciousThreshold: number;
}
export interface LockoutCheckResult {
    readonly blocked: boolean;
    readonly retryAfterSeconds: number;
}
/**
 * Abuse-resistant brute force & credential stuffing guard.
 * Keys lockouts on `(email, ipAddress)` so an attacker cannot trivially deny service
 * to a legitimate user from a different IP, while still flagging distributed credential stuffing.
 */
export declare class BruteForceGuard {
    private readonly scopedFailures;
    private readonly emailVelocity;
    private readonly policy;
    constructor(policy?: Partial<LockoutPolicy>);
    assertNotLocked(normalizedEmail: string, ipAddress?: string): void;
    /**
     * Records a failed login attempt and returns whether distributed credential stuffing
     * activity crossed the suspicious threshold.
     */
    recordFailure(normalizedEmail: string, ipAddress?: string): {
        readonly locked: boolean;
        readonly suspicious: boolean;
        readonly attempts: number;
    };
    recordSuccess(normalizedEmail: string, ipAddress?: string): void;
    private scopedKey;
}
//# sourceMappingURL=rate-limiter.d.ts.map