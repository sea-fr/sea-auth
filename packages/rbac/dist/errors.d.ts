export type RbacErrorCode = 'AUTHZ_FORBIDDEN' | 'AUTHZ_TENANT_ISOLATION_VIOLATION' | 'AUTHZ_PRIVILEGE_ESCALATION_BLOCKED' | 'AUTHZ_LAST_OWNER_PROTECTED' | 'AUTHZ_NOT_FOUND' | 'AUTHZ_CONFLICT' | 'AUTHZ_INVITATION_INVALID' | 'AUTHZ_INVITATION_EXPIRED' | 'AUTHZ_CONFIG_INVALID' | 'AUTHZ_ROLE_CYCLE_DETECTED';
export interface RbacErrorOptions {
    readonly status?: number;
    readonly publicMessage?: string;
    readonly details?: Readonly<Record<string, unknown>>;
    readonly cause?: unknown;
}
/**
 * Base standalone error class for `@sea-auth/rbac`.
 * Mirrors Sea Auth's `status` + `toPublicJSON()` contract without coupling to Core.
 */
export declare class RbacError extends Error {
    readonly code: RbacErrorCode;
    readonly status: number;
    readonly publicMessage: string;
    readonly details?: Readonly<Record<string, unknown>>;
    constructor(code: RbacErrorCode, message?: string, options?: RbacErrorOptions);
    toPublicJSON(): {
        readonly error: {
            readonly code: RbacErrorCode;
            readonly message: string;
        };
    };
}
export declare class RbacAuthorizationError extends RbacError {
    constructor(code?: Extract<RbacErrorCode, 'AUTHZ_FORBIDDEN' | 'AUTHZ_TENANT_ISOLATION_VIOLATION' | 'AUTHZ_PRIVILEGE_ESCALATION_BLOCKED'>, message?: string, options?: RbacErrorOptions);
}
export declare class RbacConfigurationError extends RbacError {
    constructor(code?: Extract<RbacErrorCode, 'AUTHZ_CONFIG_INVALID' | 'AUTHZ_ROLE_CYCLE_DETECTED'>, message?: string, options?: RbacErrorOptions);
}
//# sourceMappingURL=errors.d.ts.map