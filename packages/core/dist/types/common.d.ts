/**
 * Shared foundational types for Sea Auth Core, Database Adapters, Plugins, and Integrations.
 */
export type MaybePromise<T> = T | Promise<T>;
export type DeepReadonly<T> = T extends (...args: never[]) => unknown ? T : T extends readonly (infer U)[] ? readonly DeepReadonly<U>[] : T extends object ? {
    readonly [K in keyof T]: DeepReadonly<T[K]>;
} : T;
/**
 * Human-readable duration string (e.g., "30s", "15m", "24h", "7d") or duration in seconds.
 */
export type DurationString = `${number}${'s' | 'm' | 'h' | 'd'}`;
export type DurationInput = number | DurationString;
export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'OPTIONS' | 'HEAD';
export type CookieSameSite = 'strict' | 'lax' | 'none';
export type RuntimeEnvironment = 'development' | 'test' | 'production';
export interface DeviceInfo {
    readonly browser: string;
    readonly os: string;
    readonly type: 'desktop' | 'mobile' | 'tablet' | 'cli' | 'unknown';
}
/**
 * Internal stored User entity (contains `passwordHash` — never return directly to clients).
 */
export interface UserRecord {
    readonly id: string;
    readonly email: string;
    readonly emailVerified: boolean;
    readonly name: string | null;
    readonly passwordHash: string | null;
    readonly passwordUpdatedAt: Date | null;
    readonly createdAt: Date;
    readonly updatedAt: Date;
    readonly metadata?: Readonly<Record<string, unknown>>;
}
/**
 * Safe public projection of a User entity stripped of credential hashes.
 */
export interface PublicUser {
    readonly id: string;
    readonly email: string;
    readonly emailVerified: boolean;
    readonly name: string | null;
    readonly passwordUpdatedAt?: Date | null;
    readonly createdAt: Date;
    readonly updatedAt: Date;
    readonly metadata?: Readonly<Record<string, unknown>>;
}
/**
 * Internal stored server-side Session entity.
 * Server stores only `tokenHash` (SHA-256 verifier) — never the raw session token.
 */
export interface SessionRecord {
    readonly id: string;
    readonly userId: string;
    readonly tokenHash: string;
    readonly expiresAt: Date;
    readonly absoluteExpiresAt: Date;
    readonly createdAt: Date;
    readonly lastActiveAt: Date;
    readonly ipAddress?: string | null;
    readonly userAgent?: string | null;
    readonly device?: DeviceInfo | null;
    readonly revokedAt?: Date | null;
    readonly metadata?: Readonly<Record<string, unknown>>;
}
/**
 * Safe public projection of a Session entity stripped of `tokenHash`.
 */
export interface PublicSession {
    readonly id: string;
    readonly userId: string;
    readonly expiresAt: Date;
    readonly absoluteExpiresAt: Date;
    readonly createdAt: Date;
    readonly lastActiveAt: Date;
    readonly ipAddress: string | null;
    readonly userAgent: string | null;
    readonly device: DeviceInfo | null;
    readonly metadata?: Readonly<Record<string, unknown>>;
    readonly isCurrent?: boolean;
}
export type VerificationTokenPurpose = 'email_verification' | 'password_reset';
/**
 * Single-use hashed verification token record (email verification, password reset).
 */
export interface VerificationTokenRecord {
    readonly id: string;
    readonly userId: string;
    readonly identifier: string;
    readonly purpose: VerificationTokenPurpose;
    readonly tokenHash: string;
    readonly expiresAt: Date;
    readonly createdAt: Date;
    readonly consumedAt: Date | null;
}
/**
 * Linked authentication provider account (credentials or OAuth/OIDC external account).
 * Enforces uniqueness on `(providerId, accountId)` across all adapters.
 */
export interface AccountRecord {
    readonly id: string;
    readonly userId: string;
    readonly providerId: string;
    readonly accountId: string;
    readonly accessToken: string | null;
    readonly refreshToken: string | null;
    readonly idToken: string | null;
    readonly accessTokenExpiresAt: Date | null;
    readonly refreshTokenExpiresAt: Date | null;
    readonly scope: string | null;
    readonly password: string | null;
    readonly createdAt: Date;
    readonly updatedAt: Date;
}
/**
 * Framework-agnostic HTTP request context using Web Standard APIs.
 */
export interface AuthRequestContext {
    readonly request: Request;
    readonly url: URL;
    readonly method: HttpMethod;
    readonly headers: Headers;
    readonly ipAddress?: string;
    readonly userAgent?: string;
    readonly requestId: string;
}
/**
 * Minimal Phase 1 database adapter marker contract.
 * Full CRUD, schema, and migration contracts are expanded in Phase 3.
 */
export interface DatabaseAdapterContract {
    readonly name: string;
    readonly dialect: 'postgres' | 'mysql' | 'sqlite' | 'mongodb' | 'redis' | 'memory' | 'custom';
    readonly supportsTransactions?: boolean;
    connect?(): MaybePromise<void>;
    disconnect?(): MaybePromise<void>;
    healthCheck?(): MaybePromise<{
        readonly ok: boolean;
        readonly latencyMs?: number;
    }>;
}
/**
 * Pluggable structured logger contract.
 * Implementations MUST never log secrets, raw tokens, or plaintext passwords.
 */
export interface SeaAuthLogger {
    debug(message: string, context?: Readonly<Record<string, unknown>>): void;
    info(message: string, context?: Readonly<Record<string, unknown>>): void;
    warn(message: string, context?: Readonly<Record<string, unknown>>): void;
    error(message: string, context?: Readonly<Record<string, unknown>>): void;
}
//# sourceMappingURL=common.d.ts.map