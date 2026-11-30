/**
 * Categorization of Sea Auth errors for logging, metrics, and HTTP mapping.
 */
export type SeaAuthErrorCategory = 'configuration' | 'validation' | 'authentication' | 'authorization' | 'security' | 'plugin' | 'database' | 'lifecycle' | 'internal';
/**
 * Exhaustive catalog of stable Sea Auth error codes.
 */
export type SeaAuthErrorCode = 'CONFIG_INVALID' | 'CONFIG_SECRET_REQUIRED' | 'CONFIG_SECRET_WEAK' | 'CONFIG_DURATION_INVALID' | 'CONFIG_ORIGIN_INVALID' | 'CONFIG_BASEPATH_INVALID' | 'CONFIG_COOKIE_INVALID' | 'CONFIG_PASSWORD_POLICY_INVALID' | 'ENGINE_NOT_INITIALIZED' | 'ENGINE_ALREADY_CLOSED' | 'ENGINE_INVALID_STATE' | 'VALIDATION_FAILED' | 'VALIDATION_INVALID_EMAIL' | 'VALIDATION_WEAK_PASSWORD' | 'AUTH_INVALID_CREDENTIALS' | 'AUTH_SESSION_NOT_FOUND' | 'AUTH_SESSION_EXPIRED' | 'AUTH_SESSION_REVOKED' | 'AUTH_USER_NOT_FOUND' | 'AUTH_EMAIL_ALREADY_EXISTS' | 'AUTH_EMAIL_NOT_VERIFIED' | 'AUTH_TOKEN_INVALID' | 'AUTH_TOKEN_EXPIRED' | 'AUTH_TOKEN_REPLAYED' | 'AUTHZ_FORBIDDEN' | 'AUTHZ_INSUFFICIENT_PERMISSION' | 'AUTHZ_TENANT_MISMATCH' | 'SECURITY_CSRF_FAILED' | 'SECURITY_ORIGIN_NOT_TRUSTED' | 'SECURITY_RATE_LIMITED' | 'SECURITY_ACCOUNT_LOCKED' | 'SECURITY_OPEN_REDIRECT_BLOCKED' | 'SECURITY_SUSPICIOUS_ACTIVITY' | 'PLUGIN_INVALID' | 'PLUGIN_ALREADY_REGISTERED' | 'PLUGIN_NOT_FOUND' | 'PLUGIN_MISSING_DEPENDENCY' | 'PLUGIN_CIRCULAR_DEPENDENCY' | 'PLUGIN_CONFLICT' | 'PLUGIN_INCOMPATIBLE_CORE' | 'PLUGIN_ROUTE_COLLISION' | 'PLUGIN_INIT_FAILED' | 'PLUGIN_HOOK_FAILED' | 'PLUGIN_DESTROY_FAILED' | 'DATABASE_NOT_CONFIGURED' | 'DATABASE_QUERY_FAILED' | 'DATABASE_TRANSACTION_FAILED' | 'DATABASE_CONFLICT' | 'INTERNAL_ERROR';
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
export declare const ERROR_CATALOG: Readonly<Record<SeaAuthErrorCode, ErrorDescriptor>>;
//# sourceMappingURL=error-codes.d.ts.map