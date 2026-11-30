import type { ClientFetchTransport, SeaAuthClientOptions } from './types';
/**
 * Validates and normalizes `baseURL` to block dangerous schemes such as `javascript:` or `data:`.
 */
export declare function normalizeBaseUrl(baseURL?: string): string;
/**
 * Normalizes `basePath` so it always starts with `/` and has no trailing slash (except root `/`).
 */
export declare function normalizeBasePath(basePath?: string): string;
export declare function createFetchTransport(options?: SeaAuthClientOptions): ClientFetchTransport;
//# sourceMappingURL=transport.d.ts.map