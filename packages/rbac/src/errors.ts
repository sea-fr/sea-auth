export type RbacErrorCode =
  | 'AUTHZ_FORBIDDEN'
  | 'AUTHZ_TENANT_ISOLATION_VIOLATION'
  | 'AUTHZ_PRIVILEGE_ESCALATION_BLOCKED'
  | 'AUTHZ_LAST_OWNER_PROTECTED'
  | 'AUTHZ_NOT_FOUND'
  | 'AUTHZ_CONFLICT'
  | 'AUTHZ_INVITATION_INVALID'
  | 'AUTHZ_INVITATION_EXPIRED'
  | 'AUTHZ_CONFIG_INVALID'
  | 'AUTHZ_ROLE_CYCLE_DETECTED';

export interface RbacErrorOptions {
  readonly status?: number;
  readonly publicMessage?: string;
  readonly details?: Readonly<Record<string, unknown>>;
  readonly cause?: unknown;
}

const DEFAULT_STATUS: Readonly<Record<RbacErrorCode, number>> = {
  AUTHZ_FORBIDDEN: 403,
  AUTHZ_TENANT_ISOLATION_VIOLATION: 403,
  AUTHZ_PRIVILEGE_ESCALATION_BLOCKED: 403,
  AUTHZ_LAST_OWNER_PROTECTED: 409,
  AUTHZ_NOT_FOUND: 404,
  AUTHZ_CONFLICT: 409,
  AUTHZ_INVITATION_INVALID: 400,
  AUTHZ_INVITATION_EXPIRED: 410,
  AUTHZ_CONFIG_INVALID: 500,
  AUTHZ_ROLE_CYCLE_DETECTED: 500,
};

const DEFAULT_PUBLIC_MESSAGE: Readonly<Record<RbacErrorCode, string>> = {
  AUTHZ_FORBIDDEN: 'You do not have permission to perform this action.',
  AUTHZ_TENANT_ISOLATION_VIOLATION: 'Access across tenant boundaries is denied.',
  AUTHZ_PRIVILEGE_ESCALATION_BLOCKED: 'Cannot assign or modify roles exceeding your own privilege level.',
  AUTHZ_LAST_OWNER_PROTECTED: 'Cannot remove or demote the sole owner of an organization.',
  AUTHZ_NOT_FOUND: 'The requested authorization resource was not found.',
  AUTHZ_CONFLICT: 'The requested authorization resource already exists.',
  AUTHZ_INVITATION_INVALID: 'The organization invitation token is invalid or has already been used.',
  AUTHZ_INVITATION_EXPIRED: 'The organization invitation has expired.',
  AUTHZ_CONFIG_INVALID: 'Invalid RBAC configuration.',
  AUTHZ_ROLE_CYCLE_DETECTED: 'Circular role inheritance detected.',
};

/**
 * Base standalone error class for `@sea-auth/rbac`.
 * Mirrors Sea Auth's `status` + `toPublicJSON()` contract without coupling to Core.
 */
export class RbacError extends Error {
  public readonly code: RbacErrorCode;
  public readonly status: number;
  public readonly publicMessage: string;
  public readonly details?: Readonly<Record<string, unknown>>;

  public constructor(code: RbacErrorCode, message?: string, options: RbacErrorOptions = {}) {
    super(
      message ?? DEFAULT_PUBLIC_MESSAGE[code],
      options.cause !== undefined ? { cause: options.cause } : undefined
    );
    this.name = new.target.name;
    this.code = code;
    this.status = options.status ?? DEFAULT_STATUS[code];
    this.publicMessage = options.publicMessage ?? DEFAULT_PUBLIC_MESSAGE[code];
    if (options.details !== undefined) {
      this.details = Object.freeze({ ...options.details });
    }
  }

  public toPublicJSON(): { readonly error: { readonly code: RbacErrorCode; readonly message: string } } {
    return {
      error: {
        code: this.code,
        message: this.publicMessage,
      },
    };
  }
}

export class RbacAuthorizationError extends RbacError {
  public constructor(
    code: Extract<
      RbacErrorCode,
      'AUTHZ_FORBIDDEN' | 'AUTHZ_TENANT_ISOLATION_VIOLATION' | 'AUTHZ_PRIVILEGE_ESCALATION_BLOCKED'
    > = 'AUTHZ_FORBIDDEN',
    message?: string,
    options?: RbacErrorOptions
  ) {
    super(code, message, options);
  }
}

export class RbacConfigurationError extends RbacError {
  public constructor(
    code: Extract<RbacErrorCode, 'AUTHZ_CONFIG_INVALID' | 'AUTHZ_ROLE_CYCLE_DETECTED'> = 'AUTHZ_CONFIG_INVALID',
    message?: string,
    options?: RbacErrorOptions
  ) {
    super(code, message, options);
  }
}
