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
export declare class SeaAuthClientError extends Error {
    readonly code: string;
    readonly status: number;
    readonly details?: Readonly<Record<string, unknown>>;
    readonly retryable: boolean;
    constructor(options: SeaAuthClientErrorOptions);
    toJSON(): Readonly<Record<string, unknown>>;
}
export declare function isSeaAuthClientError(value: unknown): value is SeaAuthClientError;
/**
 * Extracts a safe, structured `SeaAuthClientError` from a non-2xx HTTP response payload.
 */
export declare function parseServerErrorPayload(status: number, payload: unknown, fallbackMessage?: string): SeaAuthClientError;
//# sourceMappingURL=errors.d.ts.map