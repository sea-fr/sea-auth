import type { AnySeaAuthPlugin } from '../plugins/types';
import type { PasswordHasher } from '../security/password';
import type { LockoutPolicy, RateLimitStore } from '../security/rate-limiter';
import type { CookieSameSite, DatabaseAdapterContract, DeepReadonly, DurationInput, MaybePromise, PublicUser, RuntimeEnvironment, SeaAuthLogger } from '../types/common';
/**
 * Minimum recommended secret length (256-bit hex or >=32 printable characters).
 */
export declare const MIN_SECRET_LENGTH = 32;
/**
 * OWASP Password Storage Cheat Sheet minimum floors for Argon2id.
 */
export declare const OWASP_ARGON2ID_DEFAULTS: Readonly<{
    memoryCost: 19456;
    timeCost: 2;
    parallelism: 1;
    hashLength: 32;
}>;
export declare const OWASP_ARGON2ID_MINIMUMS: Readonly<{
    memoryCost: 12288;
    timeCost: 2;
    parallelism: 1;
    hashLength: 32;
}>;
export interface EmailAndPasswordConfig {
    readonly enabled?: boolean;
    readonly minPasswordLength?: number;
    readonly maxPasswordLength?: number;
    readonly requireUppercase?: boolean;
    readonly requireLowercase?: boolean;
    readonly requireNumber?: boolean;
    readonly requireSymbol?: boolean;
    readonly customPasswordValidator?: (password: string) => MaybePromise<string | void>;
    /** Optional password expiration age (e.g., "90d"). Undefined = no forced expiration. */
    readonly passwordMaxAge?: DurationInput;
    readonly requireEmailVerification?: boolean;
    readonly autoSignInAfterSignUp?: boolean;
}
export interface Argon2idConfig {
    /** Memory cost in KiB. Defaults to 19456 (19 MiB, OWASP baseline). */
    readonly memoryCost?: number;
    /** Iteration count. Defaults to 2 (OWASP baseline). */
    readonly timeCost?: number;
    /** Degree of parallelism. Defaults to 1. */
    readonly parallelism?: number;
    /** Output hash length in bytes. Defaults to 32. */
    readonly hashLength?: number;
}
export interface PasswordConfig {
    readonly algorithm?: 'argon2id';
    readonly argon2id?: Argon2idConfig;
    readonly rehashOnSignIn?: boolean;
    /** Optional custom PasswordHasher override (e.g., native @node-rs/argon2 or Bun.password). */
    readonly hasher?: PasswordHasher;
}
export interface SessionConfig {
    /** Sliding/idle session expiration. Default: "7d". */
    readonly expiresIn?: DurationInput;
    /** Minimum interval before touching/refreshing session expiry. Default: "1d". */
    readonly updateAge?: DurationInput;
    /** Absolute hard session lifetime cap. Default: "30d". */
    readonly absoluteMaxAge?: DurationInput;
    /** Hash session verifier before persistence. Default: true. */
    readonly hashVerifier?: boolean;
    /** Maximum active concurrent sessions per user (0 = unlimited). Default: 10. */
    readonly maxConcurrentSessions?: number;
    /** Whether to also accept `Authorization: Bearer <token>` in addition to HttpOnly cookies. Default: false. */
    readonly allowBearerToken?: boolean;
}
export interface TokensConfig {
    /** Single-use email verification token lifetime. Default: "24h". */
    readonly emailVerificationExpiresIn?: DurationInput;
    /** Single-use password reset token lifetime. Default: "15m". */
    readonly passwordResetExpiresIn?: DurationInput;
}
export interface CookieConfig {
    readonly name?: string;
    readonly path?: string;
    readonly domain?: string;
    readonly httpOnly?: boolean;
    readonly secure?: boolean;
    readonly sameSite?: CookieSameSite;
    readonly useHostPrefix?: boolean;
    readonly partitioned?: boolean;
}
export interface RateLimitConfig {
    readonly enabled?: boolean;
    readonly window?: DurationInput;
    readonly maxRequests?: number;
    readonly store?: RateLimitStore;
    readonly lockout?: Partial<LockoutPolicy>;
}
export interface EmailDeliveryContext {
    readonly user: PublicUser;
    readonly token: string;
    readonly redirectTo?: string;
    readonly expiresAt: Date;
}
export interface EmailHooksConfig {
    readonly sendVerificationEmail?: (ctx: EmailDeliveryContext) => MaybePromise<void>;
    readonly sendPasswordResetEmail?: (ctx: EmailDeliveryContext) => MaybePromise<void>;
}
export interface SecurityConfig {
    readonly csrfProtection?: boolean;
    readonly checkOrigin?: boolean;
    readonly allowOpenRedirects?: false;
    readonly timingMitigation?: boolean;
}
export interface SeaAuthConfig<TPlugins extends readonly AnySeaAuthPlugin[] = readonly AnySeaAuthPlugin[]> {
    readonly appName?: string;
    readonly environment?: RuntimeEnvironment;
    readonly basePath?: string;
    /**
     * Cryptographic secret used for signing/HMAC operations.
     * Mandatory (>= 32 chars) in production. Never serialized in diagnostics.
     */
    readonly secret?: string;
    readonly trustedOrigins?: readonly string[];
    readonly database?: DatabaseAdapterContract;
    readonly emailAndPassword?: EmailAndPasswordConfig;
    readonly password?: PasswordConfig;
    readonly session?: SessionConfig;
    readonly tokens?: TokensConfig;
    readonly cookie?: CookieConfig;
    readonly rateLimit?: RateLimitConfig;
    readonly email?: EmailHooksConfig;
    readonly security?: SecurityConfig;
    readonly plugins?: TPlugins;
    readonly logger?: SeaAuthLogger;
}
export interface ResolvedSeaAuthConfig {
    readonly appName: string;
    readonly environment: RuntimeEnvironment;
    readonly basePath: string;
    readonly secret: string | undefined;
    readonly trustedOrigins: readonly string[];
    readonly database: DatabaseAdapterContract | undefined;
    readonly emailAndPassword: {
        readonly enabled: boolean;
        readonly minPasswordLength: number;
        readonly maxPasswordLength: number;
        readonly requireUppercase: boolean;
        readonly requireLowercase: boolean;
        readonly requireNumber: boolean;
        readonly requireSymbol: boolean;
        readonly passwordMaxAgeSeconds: number | undefined;
        readonly requireEmailVerification: boolean;
        readonly autoSignInAfterSignUp: boolean;
    };
    readonly password: {
        readonly algorithm: 'argon2id';
        readonly argon2id: {
            readonly memoryCost: number;
            readonly timeCost: number;
            readonly parallelism: number;
            readonly hashLength: number;
        };
        readonly rehashOnSignIn: boolean;
    };
    readonly session: {
        readonly expiresInSeconds: number;
        readonly updateAgeSeconds: number;
        readonly absoluteMaxAgeSeconds: number;
        readonly hashVerifier: boolean;
        readonly maxConcurrentSessions: number;
        readonly allowBearerToken: boolean;
    };
    readonly tokens: {
        readonly emailVerificationExpiresInSeconds: number;
        readonly passwordResetExpiresInSeconds: number;
    };
    readonly cookie: {
        readonly name: string;
        readonly path: string;
        readonly domain: string | undefined;
        readonly httpOnly: boolean;
        readonly secure: boolean;
        readonly sameSite: CookieSameSite;
        readonly useHostPrefix: boolean;
        readonly partitioned: boolean;
    };
    readonly rateLimit: {
        readonly enabled: boolean;
        readonly windowSeconds: number;
        readonly maxRequests: number;
        readonly lockout: LockoutPolicy;
    };
    readonly security: {
        readonly csrfProtection: boolean;
        readonly checkOrigin: boolean;
        readonly allowOpenRedirects: false;
        readonly timingMitigation: boolean;
    };
}
export interface RedactedSeaAuthConfig extends Omit<ResolvedSeaAuthConfig, 'secret' | 'database'> {
    readonly secret: {
        readonly configured: boolean;
        readonly value: '[REDACTED]' | null;
        readonly meetsEntropyFloor: boolean;
    };
    readonly database: {
        readonly configured: boolean;
        readonly name: string | null;
        readonly dialect: DatabaseAdapterContract['dialect'] | null;
        readonly supportsTransactions: boolean;
    };
}
/**
 * Identity helper for ergonomic type-checked Sea Auth configuration files.
 */
export declare function defineConfig<const TPlugins extends readonly AnySeaAuthPlugin[] = readonly AnySeaAuthPlugin[]>(config: SeaAuthConfig<TPlugins>): SeaAuthConfig<TPlugins>;
/**
 * Resolves, validates, and deeply freezes a `SeaAuthConfig` with OWASP-aligned defaults.
 */
export declare function resolveConfig(input?: SeaAuthConfig): DeepReadonly<ResolvedSeaAuthConfig>;
/**
 * Returns a strictly secret-redacted representation of resolved configuration
 * safe for CLI diagnostics (`sea-auth info`, `sea-auth doctor`), logs, and telemetry.
 */
export declare function redactConfig(resolved: DeepReadonly<ResolvedSeaAuthConfig>): RedactedSeaAuthConfig;
//# sourceMappingURL=config.d.ts.map