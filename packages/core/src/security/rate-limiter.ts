import { SeaAuthSecurityError } from '../errors/sea-auth-error';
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

interface BucketEntry {
  count: number;
  resetAt: number;
}

/**
 * Default in-memory rate limit store with bounded automatic pruning of expired buckets.
 * For multi-instance production deployments, supply a Redis-backed RateLimitStore (Phase 3).
 */
export class MemoryRateLimitStore implements RateLimitStore {
  private readonly buckets = new Map<string, BucketEntry>();
  private readonly maxKeys: number;

  public constructor(maxKeys = 10000) {
    this.maxKeys = maxKeys;
  }

  public increment(
    key: string,
    windowSeconds: number,
    maxRequests: number
  ): RateLimitHitResult {
    const now = Date.now();
    this.pruneExpired(now);

    let entry = this.buckets.get(key);
    if (!entry || entry.resetAt <= now) {
      entry = {
        count: 0,
        resetAt: now + windowSeconds * 1000,
      };
      this.buckets.set(key, entry);
    }

    entry.count += 1;
    const allowed = entry.count <= maxRequests;
    const remaining = Math.max(0, maxRequests - entry.count);
    const retryAfterSeconds = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));

    return { allowed, count: entry.count, remaining, retryAfterSeconds };
  }

  public reset(key: string): void {
    this.buckets.delete(key);
  }

  private pruneExpired(now: number): void {
    if (this.buckets.size < this.maxKeys) return;
    for (const [k, entry] of this.buckets) {
      if (entry.resetAt <= now) {
        this.buckets.delete(k);
      }
    }
    // Evict oldest entry if still at capacity
    if (this.buckets.size >= this.maxKeys) {
      const oldestKey = this.buckets.keys().next().value;
      if (oldestKey !== undefined) {
        this.buckets.delete(oldestKey);
      }
    }
  }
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

interface FailureState {
  attempts: number;
  lockedUntil: number;
  lastFailedAt: number;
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
export class BruteForceGuard {
  private readonly scopedFailures = new Map<string, FailureState>();
  private readonly emailVelocity = new Map<string, { count: number; windowEnd: number }>();
  private readonly policy: LockoutPolicy;

  public constructor(policy: Partial<LockoutPolicy> = {}) {
    this.policy = Object.freeze({
      enabled: policy.enabled ?? true,
      maxFailedAttempts: policy.maxFailedAttempts ?? 5,
      baseLockoutSeconds: policy.baseLockoutSeconds ?? 60,
      maxLockoutSeconds: policy.maxLockoutSeconds ?? 900,
      suspiciousThreshold: policy.suspiciousThreshold ?? 15,
    });
  }

  public assertNotLocked(normalizedEmail: string, ipAddress?: string): void {
    if (!this.policy.enabled) return;
    const key = this.scopedKey(normalizedEmail, ipAddress);
    const state = this.scopedFailures.get(key);
    if (!state) return;

    const now = Date.now();
    if (state.lockedUntil > now) {
      const retryAfterSeconds = Math.max(1, Math.ceil((state.lockedUntil - now) / 1000));
      throw new SeaAuthSecurityError(
        'SECURITY_ACCOUNT_LOCKED',
        `Too many failed authentication attempts for this client scope. Retry after ${retryAfterSeconds}s.`,
        { details: { retryAfterSeconds } }
      );
    }
  }

  /**
   * Records a failed login attempt and returns whether distributed credential stuffing
   * activity crossed the suspicious threshold.
   */
  public recordFailure(
    normalizedEmail: string,
    ipAddress?: string
  ): { readonly locked: boolean; readonly suspicious: boolean; readonly attempts: number } {
    if (!this.policy.enabled) {
      return { locked: false, suspicious: false, attempts: 0 };
    }

    const now = Date.now();
    const key = this.scopedKey(normalizedEmail, ipAddress);
    const existing = this.scopedFailures.get(key);
    const attempts = (existing?.attempts ?? 0) + 1;

    let lockedUntil = existing?.lockedUntil ?? 0;
    let locked = false;

    if (attempts >= this.policy.maxFailedAttempts) {
      const exponent = Math.min(attempts - this.policy.maxFailedAttempts, 6);
      const cooldownSeconds = Math.min(
        this.policy.maxLockoutSeconds,
        this.policy.baseLockoutSeconds * Math.pow(2, exponent)
      );
      lockedUntil = now + cooldownSeconds * 1000;
      locked = true;
    }

    this.scopedFailures.set(key, { attempts, lockedUntil, lastFailedAt: now });

    // Track distributed attempts against the target account (15-minute sliding bucket)
    let velocity = this.emailVelocity.get(normalizedEmail);
    if (!velocity || velocity.windowEnd <= now) {
      velocity = { count: 0, windowEnd: now + 15 * 60 * 1000 };
      this.emailVelocity.set(normalizedEmail, velocity);
    }
    velocity.count += 1;

    return {
      locked,
      suspicious: velocity.count >= this.policy.suspiciousThreshold,
      attempts,
    };
  }

  public recordSuccess(normalizedEmail: string, ipAddress?: string): void {
    this.scopedFailures.delete(this.scopedKey(normalizedEmail, ipAddress));
  }

  private scopedKey(normalizedEmail: string, ipAddress?: string): string {
    return `${normalizedEmail}::${ipAddress?.trim() || 'unknown-ip'}`;
  }
}
