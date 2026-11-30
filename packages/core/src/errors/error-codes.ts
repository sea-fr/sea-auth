/**
 * Categorization of Sea Auth errors for logging, metrics, and HTTP mapping.
 */
export type SeaAuthErrorCategory =
  | 'configuration'
  | 'validation'
  | 'authentication'
  | 'authorization'
  | 'security'
  | 'plugin'
  | 'database'
  | 'lifecycle'
  | 'internal';

/**
 * Exhaustive catalog of stable Sea Auth error codes.
 */
export type SeaAuthErrorCode =
  // Configuration
  | 'CONFIG_INVALID'
  | 'CONFIG_SECRET_REQUIRED'
  | 'CONFIG_SECRET_WEAK'
  | 'CONFIG_DURATION_INVALID'
  | 'CONFIG_ORIGIN_INVALID'
  | 'CONFIG_BASEPATH_INVALID'
  | 'CONFIG_COOKIE_INVALID'
  | 'CONFIG_PASSWORD_POLICY_INVALID'
  // Lifecycle
  | 'ENGINE_NOT_INITIALIZED'
  | 'ENGINE_ALREADY_CLOSED'
  | 'ENGINE_INVALID_STATE'
  // Validation
  | 'VALIDATION_FAILED'
  | 'VALIDATION_INVALID_EMAIL'
  | 'VALIDATION_WEAK_PASSWORD'
  // Authentication (Phase 2+ contracts)
  | 'AUTH_INVALID_CREDENTIALS'
  | 'AUTH_SESSION_NOT_FOUND'
  | 'AUTH_SESSION_EXPIRED'
  | 'AUTH_SESSION_REVOKED'
  | 'AUTH_USER_NOT_FOUND'
  | 'AUTH_EMAIL_ALREADY_EXISTS'
  | 'AUTH_EMAIL_NOT_VERIFIED'
  | 'AUTH_TOKEN_INVALID'
  | 'AUTH_TOKEN_EXPIRED'
  | 'AUTH_TOKEN_REPLAYED'
  // Authorization (Phase 6+ contracts)
  | 'AUTHZ_FORBIDDEN'
  | 'AUTHZ_INSUFFICIENT_PERMISSION'
  | 'AUTHZ_TENANT_MISMATCH'
  // Security
  | 'SECURITY_CSRF_FAILED'
  | 'SECURITY_ORIGIN_NOT_TRUSTED'
  | 'SECURITY_RATE_LIMITED'
  | 'SECURITY_ACCOUNT_LOCKED'
  | 'SECURITY_OPEN_REDIRECT_BLOCKED'
  | 'SECURITY_SUSPICIOUS_ACTIVITY'
  // Plugin system
  | 'PLUGIN_INVALID'
  | 'PLUGIN_ALREADY_REGISTERED'
  | 'PLUGIN_NOT_FOUND'
  | 'PLUGIN_MISSING_DEPENDENCY'
  | 'PLUGIN_CIRCULAR_DEPENDENCY'
  | 'PLUGIN_CONFLICT'
  | 'PLUGIN_INCOMPATIBLE_CORE'
  | 'PLUGIN_ROUTE_COLLISION'
  | 'PLUGIN_INIT_FAILED'
  | 'PLUGIN_HOOK_FAILED'
  | 'PLUGIN_DESTROY_FAILED'
  // Database
  | 'DATABASE_NOT_CONFIGURED'
  | 'DATABASE_QUERY_FAILED'
  | 'DATABASE_TRANSACTION_FAILED'
  | 'DATABASE_CONFLICT'
  // Internal
  | 'INTERNAL_ERROR';

export interface ErrorDescriptor {
  readonly status: number;
  readonly category: SeaAuthErrorCategory;
  /**
   * Safe public message returned to external callers.
   * Designed to prevent user enumeration and internal state leakage (OWASP ASVS V7.4).
   */
  readonly publicMessage: string;
}

/**
 * Canonical error metadata table mapping every SeaAuthErrorCode to its
 * HTTP status code, category, and OWASP-safe public message.
 */
export const ERROR_CATALOG: Readonly<Record<SeaAuthErrorCode, ErrorDescriptor>> = Object.freeze({
  CONFIG_INVALID: {
    status: 500,
    category: 'configuration',
    publicMessage: 'Authentication service is misconfigured.',
  },
  CONFIG_SECRET_REQUIRED: {
    status: 500,
    category: 'configuration',
    publicMessage: 'Authentication service is misconfigured.',
  },
  CONFIG_SECRET_WEAK: {
    status: 500,
    category: 'configuration',
    publicMessage: 'Authentication service is misconfigured.',
  },
  CONFIG_DURATION_INVALID: {
    status: 500,
    category: 'configuration',
    publicMessage: 'Authentication service is misconfigured.',
  },
  CONFIG_ORIGIN_INVALID: {
    status: 500,
    category: 'configuration',
    publicMessage: 'Authentication service is misconfigured.',
  },
  CONFIG_BASEPATH_INVALID: {
    status: 500,
    category: 'configuration',
    publicMessage: 'Authentication service is misconfigured.',
  },
  CONFIG_COOKIE_INVALID: {
    status: 500,
    category: 'configuration',
    publicMessage: 'Authentication service is misconfigured.',
  },
  CONFIG_PASSWORD_POLICY_INVALID: {
    status: 500,
    category: 'configuration',
    publicMessage: 'Authentication service is misconfigured.',
  },

  ENGINE_NOT_INITIALIZED: {
    status: 503,
    category: 'lifecycle',
    publicMessage: 'Authentication service is starting up.',
  },
  ENGINE_ALREADY_CLOSED: {
    status: 503,
    category: 'lifecycle',
    publicMessage: 'Authentication service is unavailable.',
  },
  ENGINE_INVALID_STATE: {
    status: 500,
    category: 'lifecycle',
    publicMessage: 'Authentication service encountered a lifecycle error.',
  },

  VALIDATION_FAILED: {
    status: 400,
    category: 'validation',
    publicMessage: 'The request payload is invalid.',
  },
  VALIDATION_INVALID_EMAIL: {
    status: 400,
    category: 'validation',
    publicMessage: 'Please provide a valid email address.',
  },
  VALIDATION_WEAK_PASSWORD: {
    status: 400,
    category: 'validation',
    publicMessage: 'The password does not meet security requirements.',
  },

  AUTH_INVALID_CREDENTIALS: {
    status: 401,
    category: 'authentication',
    publicMessage: 'Invalid email or password.',
  },
  AUTH_SESSION_NOT_FOUND: {
    status: 401,
    category: 'authentication',
    publicMessage: 'Authentication is required.',
  },
  AUTH_SESSION_EXPIRED: {
    status: 401,
    category: 'authentication',
    publicMessage: 'Your session has expired. Please sign in again.',
  },
  AUTH_SESSION_REVOKED: {
    status: 401,
    category: 'authentication',
    publicMessage: 'Your session is no longer valid. Please sign in again.',
  },
  AUTH_USER_NOT_FOUND: {
    status: 401,
    category: 'authentication',
    publicMessage: 'Invalid email or password.',
  },
  AUTH_EMAIL_ALREADY_EXISTS: {
    status: 409,
    category: 'authentication',
    publicMessage: 'Unable to complete registration with the provided details.',
  },
  AUTH_EMAIL_NOT_VERIFIED: {
    status: 403,
    category: 'authentication',
    publicMessage: 'Please verify your email address before signing in.',
  },
  AUTH_TOKEN_INVALID: {
    status: 400,
    category: 'authentication',
    publicMessage: 'The verification token is invalid or has expired.',
  },
  AUTH_TOKEN_EXPIRED: {
    status: 400,
    category: 'authentication',
    publicMessage: 'The verification token is invalid or has expired.',
  },
  AUTH_TOKEN_REPLAYED: {
    status: 400,
    category: 'authentication',
    publicMessage: 'The verification token has already been used.',
  },

  AUTHZ_FORBIDDEN: {
    status: 403,
    category: 'authorization',
    publicMessage: 'You do not have permission to perform this action.',
  },
  AUTHZ_INSUFFICIENT_PERMISSION: {
    status: 403,
    category: 'authorization',
    publicMessage: 'You do not have permission to perform this action.',
  },
  AUTHZ_TENANT_MISMATCH: {
    status: 403,
    category: 'authorization',
    publicMessage: 'You do not have access to the requested organization.',
  },

  SECURITY_CSRF_FAILED: {
    status: 403,
    category: 'security',
    publicMessage: 'Request verification failed. Please refresh and try again.',
  },
  SECURITY_ORIGIN_NOT_TRUSTED: {
    status: 403,
    category: 'security',
    publicMessage: 'Request origin is not permitted.',
  },
  SECURITY_RATE_LIMITED: {
    status: 429,
    category: 'security',
    publicMessage: 'Too many requests. Please try again later.',
  },
  SECURITY_ACCOUNT_LOCKED: {
    status: 423,
    category: 'security',
    publicMessage: 'Account is temporarily locked. Please try again later.',
  },
  SECURITY_OPEN_REDIRECT_BLOCKED: {
    status: 400,
    category: 'security',
    publicMessage: 'The requested redirect destination is not permitted.',
  },
  SECURITY_SUSPICIOUS_ACTIVITY: {
    status: 403,
    category: 'security',
    publicMessage: 'Additional verification is required to continue.',
  },

  PLUGIN_INVALID: {
    status: 500,
    category: 'plugin',
    publicMessage: 'Authentication plugin error.',
  },
  PLUGIN_ALREADY_REGISTERED: {
    status: 500,
    category: 'plugin',
    publicMessage: 'Authentication plugin error.',
  },
  PLUGIN_NOT_FOUND: {
    status: 500,
    category: 'plugin',
    publicMessage: 'Authentication plugin error.',
  },
  PLUGIN_MISSING_DEPENDENCY: {
    status: 500,
    category: 'plugin',
    publicMessage: 'Authentication plugin error.',
  },
  PLUGIN_CIRCULAR_DEPENDENCY: {
    status: 500,
    category: 'plugin',
    publicMessage: 'Authentication plugin error.',
  },
  PLUGIN_CONFLICT: {
    status: 500,
    category: 'plugin',
    publicMessage: 'Authentication plugin error.',
  },
  PLUGIN_INCOMPATIBLE_CORE: {
    status: 500,
    category: 'plugin',
    publicMessage: 'Authentication plugin error.',
  },
  PLUGIN_ROUTE_COLLISION: {
    status: 500,
    category: 'plugin',
    publicMessage: 'Authentication plugin error.',
  },
  PLUGIN_INIT_FAILED: {
    status: 500,
    category: 'plugin',
    publicMessage: 'Authentication plugin error.',
  },
  PLUGIN_HOOK_FAILED: {
    status: 500,
    category: 'plugin',
    publicMessage: 'Authentication plugin error.',
  },
  PLUGIN_DESTROY_FAILED: {
    status: 500,
    category: 'plugin',
    publicMessage: 'Authentication plugin error.',
  },

  DATABASE_NOT_CONFIGURED: {
    status: 500,
    category: 'database',
    publicMessage: 'Authentication storage is unavailable.',
  },
  DATABASE_QUERY_FAILED: {
    status: 500,
    category: 'database',
    publicMessage: 'An internal storage error occurred.',
  },
  DATABASE_TRANSACTION_FAILED: {
    status: 500,
    category: 'database',
    publicMessage: 'An internal storage error occurred.',
  },
  DATABASE_CONFLICT: {
    status: 409,
    category: 'database',
    publicMessage: 'The requested change conflicts with existing data.',
  },

  INTERNAL_ERROR: {
    status: 500,
    category: 'internal',
    publicMessage: 'An unexpected error occurred.',
  },
});
