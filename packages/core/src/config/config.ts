import { SeaAuthConfigError } from '../errors/sea-auth-error';
import type { AnySeaAuthPlugin } from '../plugins/types';
import type { PasswordHasher } from '../security/password';
import type { LockoutPolicy, RateLimitStore } from '../security/rate-limiter';
import type {
  CookieSameSite,
  DatabaseAdapterContract,
  DeepReadonly,
  DurationInput,
  MaybePromise,
  PublicUser,
  RuntimeEnvironment,
  SeaAuthLogger,
} from '../types/common';
import { parseDurationToSeconds } from './duration';

/**
 * Minimum recommended secret length (256-bit hex or >=32 printable characters).
 */
export const MIN_SECRET_LENGTH = 32;

/**
 * OWASP Password Storage Cheat Sheet minimum floors for Argon2id.
 */
export const OWASP_ARGON2ID_DEFAULTS = Object.freeze({
  memoryCost: 19456, // 19 MiB
  timeCost: 2,
  parallelism: 1,
  hashLength: 32,
});

export const OWASP_ARGON2ID_MINIMUMS = Object.freeze({
  memoryCost: 12288, // 12 MiB hard floor
  timeCost: 2,
  parallelism: 1,
  hashLength: 32,
});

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

export interface SeaAuthConfig<
  TPlugins extends readonly AnySeaAuthPlugin[] = readonly AnySeaAuthPlugin[],
> {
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

const CONTROL_CHAR_REGEX = /[\u0000-\u001F\u007F]/;

function detectDefaultEnvironment(): RuntimeEnvironment {
  const proc = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process;
  const nodeEnv = proc?.env?.['NODE_ENV'];
  if (nodeEnv === 'production') return 'production';
  if (nodeEnv === 'test') return 'test';
  return 'development';
}

function normalizeBasePath(raw?: string): string {
  const value = (raw ?? '/api/auth').trim();
  if (value.length === 0) {
    throw new SeaAuthConfigError(
      'CONFIG_BASEPATH_INVALID',
      'Configuration field "basePath" cannot be empty.'
    );
  }
  if (
    CONTROL_CHAR_REGEX.test(value) ||
    /\s/.test(value) ||
    value.includes('..') ||
    value.includes('?') ||
    value.includes('#') ||
    value.includes('\\')
  ) {
    throw new SeaAuthConfigError(
      'CONFIG_BASEPATH_INVALID',
      `Configuration field "basePath" ("${value}") contains disallowed characters or path traversal segments.`
    );
  }
  const withLeadingSlash = value.startsWith('/') ? value : `/${value}`;
  const collapsed = withLeadingSlash.replace(/\/{2,}/g, '/');
  return collapsed.length > 1 ? collapsed.replace(/\/+$/, '') : collapsed;
}

function validateSecret(secret: string | undefined, environment: RuntimeEnvironment): string | undefined {
  if (secret === undefined) {
    if (environment === 'production') {
      throw new SeaAuthConfigError(
        'CONFIG_SECRET_REQUIRED',
        'Configuration field "secret" is mandatory in production mode and must be at least 32 characters long.'
      );
    }
    return undefined;
  }

  const trimmed = secret.trim();
  if (trimmed.length < MIN_SECRET_LENGTH) {
    throw new SeaAuthConfigError(
      'CONFIG_SECRET_WEAK',
      `Configuration field "secret" must be at least ${MIN_SECRET_LENGTH} characters long.`
    );
  }

  const uniqueChars = new Set(trimmed).size;
  if (uniqueChars < 8) {
    throw new SeaAuthConfigError(
      'CONFIG_SECRET_WEAK',
      'Configuration field "secret" has insufficient character diversity. Use a cryptographically random value.'
    );
  }

  return trimmed;
}

function normalizeTrustedOrigins(origins?: readonly string[]): readonly string[] {
  if (!origins || origins.length === 0) {
    return Object.freeze([]);
  }

  const normalized = new Set<string>();
  for (const rawOrigin of origins) {
    if (typeof rawOrigin !== 'string' || rawOrigin.trim().length === 0) {
      throw new SeaAuthConfigError(
        'CONFIG_ORIGIN_INVALID',
        'Every entry in "trustedOrigins" must be a non-empty origin URL string.'
      );
    }

    const candidate = rawOrigin.trim();
    if (candidate === '*' || candidate.includes('*')) {
      throw new SeaAuthConfigError(
        'CONFIG_ORIGIN_INVALID',
        `Wildcard origins ("${candidate}") are prohibited in "trustedOrigins" for CSRF and CORS safety.`
      );
    }

    let parsed: URL;
    try {
      parsed = new URL(candidate);
    } catch {
      throw new SeaAuthConfigError(
        'CONFIG_ORIGIN_INVALID',
        `Invalid URL in "trustedOrigins": "${candidate}". Expected an explicit http(s) origin.`
      );
    }

    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      throw new SeaAuthConfigError(
        'CONFIG_ORIGIN_INVALID',
        `Unsupported protocol "${parsed.protocol}" in "trustedOrigins". Only "https:" and "http:" are allowed.`
      );
    }

    if (parsed.username !== '' || parsed.password !== '') {
      throw new SeaAuthConfigError(
        'CONFIG_ORIGIN_INVALID',
        'Origins in "trustedOrigins" must not contain embedded credentials.'
      );
    }

    if (parsed.pathname !== '/' || parsed.search !== '' || parsed.hash !== '') {
      throw new SeaAuthConfigError(
        'CONFIG_ORIGIN_INVALID',
        `Origin "${candidate}" must not contain a path, query string, or hash fragment.`
      );
    }

    normalized.add(parsed.origin);
  }

  return Object.freeze(Array.from(normalized));
}

function resolveCookieConfig(
  cookie: CookieConfig | undefined,
  environment: RuntimeEnvironment
): ResolvedSeaAuthConfig['cookie'] {
  const useHostPrefix = cookie?.useHostPrefix ?? false;
  const secure = cookie?.secure ?? environment === 'production';
  const sameSite: CookieSameSite = cookie?.sameSite ?? 'lax';
  const httpOnly = cookie?.httpOnly ?? true;
  const path = cookie?.path ?? '/';
  const domain = cookie?.domain;
  const partitioned = cookie?.partitioned ?? false;
  const rawName = (cookie?.name ?? 'sea_auth_session').trim();

  if (rawName.length === 0 || !/^[a-zA-Z0-9_.-]+$/.test(rawName)) {
    throw new SeaAuthConfigError(
      'CONFIG_COOKIE_INVALID',
      `Cookie name "${rawName}" contains invalid characters.`
    );
  }

  if (sameSite === 'none' && !secure) {
    throw new SeaAuthConfigError(
      'CONFIG_COOKIE_INVALID',
      'Cookie configuration with sameSite="none" requires secure=true.'
    );
  }

  if (partitioned && !secure) {
    throw new SeaAuthConfigError(
      'CONFIG_COOKIE_INVALID',
      'Cookie configuration with partitioned=true requires secure=true.'
    );
  }

  if (useHostPrefix) {
    if (!secure) {
      throw new SeaAuthConfigError(
        'CONFIG_COOKIE_INVALID',
        '__Host- cookie prefix requires secure=true.'
      );
    }
    if (path !== '/') {
      throw new SeaAuthConfigError(
        'CONFIG_COOKIE_INVALID',
        '__Host- cookie prefix requires path="/".'
      );
    }
    if (domain !== undefined) {
      throw new SeaAuthConfigError(
        'CONFIG_COOKIE_INVALID',
        '__Host- cookie prefix prohibits specifying a cookie domain.'
      );
    }
  }

  const finalName = useHostPrefix && !rawName.startsWith('__Host-') ? `__Host-${rawName}` : rawName;

  return Object.freeze({
    name: finalName,
    path,
    domain,
    httpOnly,
    secure,
    sameSite,
    useHostPrefix,
    partitioned,
  });
}

function deepFreeze<T>(value: T): DeepReadonly<T> {
  if (value !== null && typeof value === 'object') {
    Object.freeze(value);
    for (const key of Object.keys(value as Record<string, unknown>)) {
      const prop = (value as Record<string, unknown>)[key];
      if (prop !== null && typeof prop === 'object' && !Object.isFrozen(prop)) {
        deepFreeze(prop);
      }
    }
  }
  return value as DeepReadonly<T>;
}

/**
 * Identity helper for ergonomic type-checked Sea Auth configuration files.
 */
export function defineConfig<
  const TPlugins extends readonly AnySeaAuthPlugin[] = readonly AnySeaAuthPlugin[],
>(config: SeaAuthConfig<TPlugins>): SeaAuthConfig<TPlugins> {
  return config;
}

/**
 * Resolves, validates, and deeply freezes a `SeaAuthConfig` with OWASP-aligned defaults.
 */
export function resolveConfig(input: SeaAuthConfig = {}): DeepReadonly<ResolvedSeaAuthConfig> {
  const environment = input.environment ?? detectDefaultEnvironment();
  const appName = (input.appName ?? 'Sea Auth').trim() || 'Sea Auth';
  const basePath = normalizeBasePath(input.basePath);
  const secret = validateSecret(input.secret, environment);
  const trustedOrigins = normalizeTrustedOrigins(input.trustedOrigins);

  const minPasswordLength = input.emailAndPassword?.minPasswordLength ?? 10;
  const maxPasswordLength = input.emailAndPassword?.maxPasswordLength ?? 128;

  if (!Number.isInteger(minPasswordLength) || minPasswordLength < 8) {
    throw new SeaAuthConfigError(
      'CONFIG_PASSWORD_POLICY_INVALID',
      'Configuration field "emailAndPassword.minPasswordLength" must be an integer >= 8.'
    );
  }
  if (!Number.isInteger(maxPasswordLength) || maxPasswordLength < minPasswordLength || maxPasswordLength > 1024) {
    throw new SeaAuthConfigError(
      'CONFIG_PASSWORD_POLICY_INVALID',
      'Configuration field "emailAndPassword.maxPasswordLength" must be >= minPasswordLength and <= 1024.'
    );
  }

  const memoryCost = input.password?.argon2id?.memoryCost ?? OWASP_ARGON2ID_DEFAULTS.memoryCost;
  const timeCost = input.password?.argon2id?.timeCost ?? OWASP_ARGON2ID_DEFAULTS.timeCost;
  const parallelism = input.password?.argon2id?.parallelism ?? OWASP_ARGON2ID_DEFAULTS.parallelism;
  const hashLength = input.password?.argon2id?.hashLength ?? OWASP_ARGON2ID_DEFAULTS.hashLength;

  if (
    memoryCost < OWASP_ARGON2ID_MINIMUMS.memoryCost ||
    timeCost < OWASP_ARGON2ID_MINIMUMS.timeCost ||
    parallelism < OWASP_ARGON2ID_MINIMUMS.parallelism ||
    hashLength < OWASP_ARGON2ID_MINIMUMS.hashLength
  ) {
    throw new SeaAuthConfigError(
      'CONFIG_PASSWORD_POLICY_INVALID',
      `Argon2id parameters fall below OWASP minimum security floor (memoryCost >= ${OWASP_ARGON2ID_MINIMUMS.memoryCost}, timeCost >= ${OWASP_ARGON2ID_MINIMUMS.timeCost}, parallelism >= ${OWASP_ARGON2ID_MINIMUMS.parallelism}, hashLength >= ${OWASP_ARGON2ID_MINIMUMS.hashLength}).`
    );
  }

  const expiresInSeconds = parseDurationToSeconds(input.session?.expiresIn ?? '7d', {
    fieldName: 'session.expiresIn',
    minSeconds: 60,
  });
  const updateAgeSeconds = parseDurationToSeconds(input.session?.updateAge ?? '1d', {
    fieldName: 'session.updateAge',
    minSeconds: 10,
    maxSeconds: expiresInSeconds,
  });
  const absoluteMaxAgeSeconds = parseDurationToSeconds(
    input.session?.absoluteMaxAge ?? '30d',
    {
      fieldName: 'session.absoluteMaxAge',
      minSeconds: expiresInSeconds,
    }
  );
  const maxConcurrentSessions = input.session?.maxConcurrentSessions ?? 10;
  if (!Number.isInteger(maxConcurrentSessions) || maxConcurrentSessions < 0) {
    throw new SeaAuthConfigError(
      'CONFIG_INVALID',
      'Configuration field "session.maxConcurrentSessions" must be a non-negative integer.'
    );
  }

  const rateLimitWindowSeconds = parseDurationToSeconds(input.rateLimit?.window ?? '1m', {
    fieldName: 'rateLimit.window',
    minSeconds: 1,
    maxSeconds: 86400,
  });
  const rateLimitMaxRequests = input.rateLimit?.maxRequests ?? 60;
  if (!Number.isInteger(rateLimitMaxRequests) || rateLimitMaxRequests < 1) {
    throw new SeaAuthConfigError(
      'CONFIG_INVALID',
      'Configuration field "rateLimit.maxRequests" must be a positive integer.'
    );
  }

  const passwordMaxAgeSeconds =
    input.emailAndPassword?.passwordMaxAge !== undefined
      ? parseDurationToSeconds(input.emailAndPassword.passwordMaxAge, {
          fieldName: 'emailAndPassword.passwordMaxAge',
          minSeconds: 60,
        })
      : undefined;

  const emailVerificationExpiresInSeconds = parseDurationToSeconds(
    input.tokens?.emailVerificationExpiresIn ?? '24h',
    {
      fieldName: 'tokens.emailVerificationExpiresIn',
      minSeconds: 60,
      maxSeconds: 7 * 86400,
    }
  );

  const passwordResetExpiresInSeconds = parseDurationToSeconds(
    input.tokens?.passwordResetExpiresIn ?? '15m',
    {
      fieldName: 'tokens.passwordResetExpiresIn',
      minSeconds: 60,
      maxSeconds: 24 * 3600,
    }
  );

  const resolved: ResolvedSeaAuthConfig = {
    appName,
    environment,
    basePath,
    secret,
    trustedOrigins,
    database: input.database,
    emailAndPassword: {
      enabled: input.emailAndPassword?.enabled ?? true,
      minPasswordLength,
      maxPasswordLength,
      requireUppercase: input.emailAndPassword?.requireUppercase ?? false,
      requireLowercase: input.emailAndPassword?.requireLowercase ?? false,
      requireNumber: input.emailAndPassword?.requireNumber ?? false,
      requireSymbol: input.emailAndPassword?.requireSymbol ?? false,
      passwordMaxAgeSeconds,
      requireEmailVerification: input.emailAndPassword?.requireEmailVerification ?? false,
      autoSignInAfterSignUp: input.emailAndPassword?.autoSignInAfterSignUp ?? true,
    },
    password: {
      algorithm: 'argon2id',
      argon2id: {
        memoryCost,
        timeCost,
        parallelism,
        hashLength,
      },
      rehashOnSignIn: input.password?.rehashOnSignIn ?? true,
    },
    session: {
      expiresInSeconds,
      updateAgeSeconds,
      absoluteMaxAgeSeconds,
      hashVerifier: input.session?.hashVerifier ?? true,
      maxConcurrentSessions,
      allowBearerToken: input.session?.allowBearerToken ?? false,
    },
    tokens: {
      emailVerificationExpiresInSeconds,
      passwordResetExpiresInSeconds,
    },
    cookie: resolveCookieConfig(input.cookie, environment),
    rateLimit: {
      enabled: input.rateLimit?.enabled ?? true,
      windowSeconds: rateLimitWindowSeconds,
      maxRequests: rateLimitMaxRequests,
      lockout: {
        enabled: input.rateLimit?.lockout?.enabled ?? true,
        maxFailedAttempts: input.rateLimit?.lockout?.maxFailedAttempts ?? 5,
        baseLockoutSeconds: input.rateLimit?.lockout?.baseLockoutSeconds ?? 60,
        maxLockoutSeconds: input.rateLimit?.lockout?.maxLockoutSeconds ?? 900,
        suspiciousThreshold: input.rateLimit?.lockout?.suspiciousThreshold ?? 15,
      },
    },
    security: {
      csrfProtection: input.security?.csrfProtection ?? true,
      checkOrigin: input.security?.checkOrigin ?? true,
      allowOpenRedirects: false,
      timingMitigation: input.security?.timingMitigation ?? true,
    },
  };

  return deepFreeze(resolved);
}

/**
 * Returns a strictly secret-redacted representation of resolved configuration
 * safe for CLI diagnostics (`sea-auth info`, `sea-auth doctor`), logs, and telemetry.
 */
export function redactConfig(
  resolved: DeepReadonly<ResolvedSeaAuthConfig>
): RedactedSeaAuthConfig {
  return {
    appName: resolved.appName,
    environment: resolved.environment,
    basePath: resolved.basePath,
    trustedOrigins: [...resolved.trustedOrigins],
    emailAndPassword: { ...resolved.emailAndPassword },
    password: {
      algorithm: resolved.password.algorithm,
      argon2id: { ...resolved.password.argon2id },
      rehashOnSignIn: resolved.password.rehashOnSignIn,
    },
    session: { ...resolved.session },
    tokens: { ...resolved.tokens },
    cookie: { ...resolved.cookie },
    rateLimit: {
      enabled: resolved.rateLimit.enabled,
      windowSeconds: resolved.rateLimit.windowSeconds,
      maxRequests: resolved.rateLimit.maxRequests,
      lockout: { ...resolved.rateLimit.lockout },
    },
    security: { ...resolved.security },
    secret: {
      configured: resolved.secret !== undefined,
      value: resolved.secret !== undefined ? '[REDACTED]' : null,
      meetsEntropyFloor:
        resolved.secret !== undefined && resolved.secret.length >= MIN_SECRET_LENGTH,
    },
    database: {
      configured: resolved.database !== undefined,
      name: resolved.database?.name ?? null,
      dialect: resolved.database?.dialect ?? null,
      supportsTransactions: Boolean(resolved.database?.supportsTransactions),
    },
  };
}
