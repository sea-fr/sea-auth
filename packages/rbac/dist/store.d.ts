import type { RbacStore } from './types';
/**
 * Generates a cryptographically strong opaque token (CSPRNG Base64URL).
 */
export declare function generateOpaqueToken(byteLength?: number): string;
/**
 * Generates a prefixed random entity ID using Web Crypto CSPRNG.
 */
export declare function generateEntityId(prefix: string): string;
/**
 * Computes a lowercase SHA-256 hex digest using Web Crypto (`crypto.subtle`).
 */
export declare function sha256HexAsync(input: string): Promise<string>;
/**
 * Normalizes and validates an organization/team slug (lowercase alphanumeric + hyphens).
 */
export declare function normalizeSlug(raw: string): string;
/**
 * Zero-dependency in-memory `RbacStore` with slug uniqueness, cascade cleanup,
 * defensive record cloning, and atomic single-use invitation consumption.
 */
export declare function createMemoryRbacStore(): RbacStore;
//# sourceMappingURL=store.d.ts.map