import {
  ERROR_CATALOG,
  type SeaAuthErrorCategory,
  type SeaAuthErrorCode,
} from './error-codes';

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
export class SeaAuthError extends Error {
  public readonly code: SeaAuthErrorCode;
  public readonly category: SeaAuthErrorCategory;
  public readonly status: number;
  public readonly publicMessage: string;
  public readonly details?: Readonly<Record<string, unknown>>;
  public readonly timestamp: string;

  public constructor(
    code: SeaAuthErrorCode,
    message?: string,
    options: SeaAuthErrorOptions = {}
  ) {
    const descriptor = ERROR_CATALOG[code];
    super(message ?? descriptor.publicMessage, options.cause !== undefined ? { cause: options.cause } : undefined);

    this.name = new.target.name;
    this.code = code;
    this.category = descriptor.category;
    this.status = options.status ?? descriptor.status;
    this.publicMessage = options.publicMessage ?? descriptor.publicMessage;
    if (options.details !== undefined) {
      this.details = Object.freeze({ ...options.details });
    }
    this.timestamp = new Date().toISOString();

    const errorCtor = Error as ErrorConstructor & {
      captureStackTrace?: (targetObject: object, constructorOpt?: abstract new (...args: never[]) => unknown) => void;
    };
    if (typeof errorCtor.captureStackTrace === 'function') {
      errorCtor.captureStackTrace(this, new.target);
    }
  }

  /**
   * Returns an HTTP-safe JSON payload stripped of stack traces, internal details,
   * and underlying causes.
   */
  public toPublicJSON(): PublicErrorPayload {
    return {
      error: {
        code: this.code,
        message: this.publicMessage,
      },
    };
  }
}

export class SeaAuthConfigError extends SeaAuthError {
  public constructor(
    code: Extract<SeaAuthErrorCode, `CONFIG_${string}` | `ENGINE_${string}`>,
    message: string,
    options?: SeaAuthErrorOptions
  ) {
    super(code, message, options);
  }
}

export class SeaAuthPluginError extends SeaAuthError {
  public readonly pluginId?: string;

  public constructor(
    code: Extract<SeaAuthErrorCode, `PLUGIN_${string}`>,
    message: string,
    options: SeaAuthErrorOptions & { readonly pluginId?: string } = {}
  ) {
    super(code, message, options);
    if (options.pluginId !== undefined) {
      this.pluginId = options.pluginId;
    }
  }
}

export class SeaAuthValidationError extends SeaAuthError {
  public constructor(
    code: Extract<SeaAuthErrorCode, `VALIDATION_${string}`>,
    message: string,
    options?: SeaAuthErrorOptions
  ) {
    super(code, message, options);
  }
}

export class SeaAuthAuthenticationError extends SeaAuthError {
  public constructor(
    code: Extract<SeaAuthErrorCode, `AUTH_${string}`>,
    message?: string,
    options?: SeaAuthErrorOptions
  ) {
    super(code, message, options);
  }
}

export class SeaAuthAuthorizationError extends SeaAuthError {
  public constructor(
    code: Extract<SeaAuthErrorCode, `AUTHZ_${string}`>,
    message?: string,
    options?: SeaAuthErrorOptions
  ) {
    super(code, message, options);
  }
}

export class SeaAuthSecurityError extends SeaAuthError {
  public constructor(
    code: Extract<SeaAuthErrorCode, `SECURITY_${string}`>,
    message?: string,
    options?: SeaAuthErrorOptions
  ) {
    super(code, message, options);
  }
}

export class SeaAuthDatabaseError extends SeaAuthError {
  public constructor(
    code: Extract<SeaAuthErrorCode, `DATABASE_${string}`>,
    message: string,
    options?: SeaAuthErrorOptions
  ) {
    super(code, message, options);
  }
}

/**
 * Type guard checking whether an unknown value is a `SeaAuthError`.
 */
export function isSeaAuthError(value: unknown): value is SeaAuthError {
  return value instanceof SeaAuthError;
}

/**
 * Safely normalizes any unknown thrown value into a `SeaAuthError`
 * without leaking sensitive details in public responses.
 */
export function toSeaAuthError(value: unknown): SeaAuthError {
  if (isSeaAuthError(value)) {
    return value;
  }
  return new SeaAuthError('INTERNAL_ERROR', 'An unexpected internal error occurred.', {
    cause: value,
  });
}
