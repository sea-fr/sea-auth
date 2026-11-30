/**
 * Structured error thrown or returned by `@sea-auth/client`.
 */
export interface SeaAuthClientErrorOptions {
  readonly code: string;
  readonly message: string;
  readonly status: number;
  readonly details?: Readonly<Record<string, unknown>>;
  readonly retryable?: boolean;
  readonly cause?: unknown;
}

export class SeaAuthClientError extends Error {
  public readonly code: string;
  public readonly status: number;
  public readonly details?: Readonly<Record<string, unknown>>;
  public readonly retryable: boolean;

  constructor(options: SeaAuthClientErrorOptions) {
    super(options.message, options.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = 'SeaAuthClientError';
    this.code = options.code;
    this.status = options.status;
    this.retryable =
      options.retryable ?? (options.status === 0 || options.status === 429 || options.status >= 500);
    if (options.details !== undefined) {
      this.details = options.details;
    }
    Object.setPrototypeOf(this, new.target.prototype);
  }

  public toJSON(): Readonly<Record<string, unknown>> {
    return {
      name: this.name,
      code: this.code,
      status: this.status,
      message: this.message,
      retryable: this.retryable,
      ...(this.details !== undefined ? { details: this.details } : {}),
    };
  }
}

export function isSeaAuthClientError(value: unknown): value is SeaAuthClientError {
  return value instanceof SeaAuthClientError;
}

/**
 * Extracts a safe, structured `SeaAuthClientError` from a non-2xx HTTP response payload.
 */
export function parseServerErrorPayload(
  status: number,
  payload: unknown,
  fallbackMessage = 'Authentication request failed.'
): SeaAuthClientError {
  if (payload && typeof payload === 'object' && !Array.isArray(payload)) {
    const root = payload as Record<string, unknown>;
    const errObj =
      root['error'] && typeof root['error'] === 'object' && !Array.isArray(root['error'])
        ? (root['error'] as Record<string, unknown>)
        : root;

    const code =
      typeof errObj['code'] === 'string' && errObj['code'].trim().length > 0
        ? errObj['code']
        : status === 401
          ? 'AUTH_UNAUTHORIZED'
          : status === 403
            ? 'AUTH_FORBIDDEN'
            : status === 429
              ? 'RATE_LIMIT_EXCEEDED'
              : 'HTTP_ERROR';

    const message =
      typeof errObj['message'] === 'string' && errObj['message'].trim().length > 0
        ? errObj['message']
        : fallbackMessage;

    const details =
      errObj['details'] &&
      typeof errObj['details'] === 'object' &&
      !Array.isArray(errObj['details'])
        ? (errObj['details'] as Readonly<Record<string, unknown>>)
        : undefined;

    return new SeaAuthClientError({
      code,
      message,
      status,
      ...(details !== undefined ? { details } : {}),
    });
  }

  return new SeaAuthClientError({
    code: status === 401 ? 'AUTH_UNAUTHORIZED' : status === 403 ? 'AUTH_FORBIDDEN' : 'HTTP_ERROR',
    message: fallbackMessage,
    status,
  });
}
