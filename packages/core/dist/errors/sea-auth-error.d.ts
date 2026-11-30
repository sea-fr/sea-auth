import { type SeaAuthErrorCategory, type SeaAuthErrorCode } from './error-codes';
export interface SeaAuthErrorOptions {
    /**
     * Optional explicit public message override. Keep generic to avoid
     * exposing sensitive internals or account existence signals.
     */
    readonly publicMessage?: string;
    /**
     * Optional HTTP status override. Defaults to the catalog status for `code`.
     */
    readonly status?: number;
    /**
     * Internal structured context for server-side logs. Never serialized in `toPublicJSON()`.
     */
    readonly details?: Readonly<Record<string, unknown>>;
    /**
     * Underlying root cause error (kept internal, never exposed in `toPublicJSON()`).
     */
    readonly cause?: unknown;
}
export interface PublicErrorPayload {
    readonly error: {
        readonly code: SeaAuthErrorCode;
        readonly message: string;
    };
}
/**
 * Base error class for all Sea Auth errors.
 * Enforces separation between internal diagnostic details and OWASP-safe public output.
 */
export declare class SeaAuthError extends Error {
    readonly code: SeaAuthErrorCode;
    readonly category: SeaAuthErrorCategory;
    readonly status: number;
    readonly publicMessage: string;
    readonly details?: Readonly<Record<string, unknown>>;
    readonly timestamp: string;
    constructor(code: SeaAuthErrorCode, message?: string, options?: SeaAuthErrorOptions);
    /**
     * Returns an HTTP-safe JSON payload stripped of stack traces, internal details,
     * and underlying causes.
     */
    toPublicJSON(): PublicErrorPayload;
}
export declare class SeaAuthConfigError extends SeaAuthError {
    constructor(code: Extract<SeaAuthErrorCode, `CONFIG_${string}` | `ENGINE_${string}`>, message: string, options?: SeaAuthErrorOptions);
}
export declare class SeaAuthPluginError extends SeaAuthError {
    readonly pluginId?: string;
    constructor(code: Extract<SeaAuthErrorCode, `PLUGIN_${string}`>, message: string, options?: SeaAuthErrorOptions & {
        readonly pluginId?: string;
    });
}
export declare class SeaAuthValidationError extends SeaAuthError {
    constructor(code: Extract<SeaAuthErrorCode, `VALIDATION_${string}`>, message: string, options?: SeaAuthErrorOptions);
}
export declare class SeaAuthAuthenticationError extends SeaAuthError {
    constructor(code: Extract<SeaAuthErrorCode, `AUTH_${string}`>, message?: string, options?: SeaAuthErrorOptions);
}
export declare class SeaAuthAuthorizationError extends SeaAuthError {
    constructor(code: Extract<SeaAuthErrorCode, `AUTHZ_${string}`>, message?: string, options?: SeaAuthErrorOptions);
}
export declare class SeaAuthSecurityError extends SeaAuthError {
    constructor(code: Extract<SeaAuthErrorCode, `SECURITY_${string}`>, message?: string, options?: SeaAuthErrorOptions);
}
export declare class SeaAuthDatabaseError extends SeaAuthError {
    constructor(code: Extract<SeaAuthErrorCode, `DATABASE_${string}`>, message: string, options?: SeaAuthErrorOptions);
}
/**
 * Type guard checking whether an unknown value is a `SeaAuthError`.
 */
export declare function isSeaAuthError(value: unknown): value is SeaAuthError;
/**
 * Safely normalizes any unknown thrown value into a `SeaAuthError`
 * without leaking sensitive details in public responses.
 */
export declare function toSeaAuthError(value: unknown): SeaAuthError;
//# sourceMappingURL=sea-auth-error.d.ts.map