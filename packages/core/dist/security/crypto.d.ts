/**
 * Generates cryptographically secure random bytes using Web Standard Crypto API.
 */
export declare function generateRandomBytes(length: number): Uint8Array;
/**
 * Encodes raw bytes to standard Base64 without relying on Node.js Buffer.
 */
export declare function bytesToBase64(bytes: Uint8Array, pad?: boolean): string;
/**
 * Decodes standard or unpadded Base64 into bytes without relying on Node.js Buffer.
 */
export declare function base64ToBytes(input: string): Uint8Array;
/**
 * Encodes bytes into URL-safe Base64 without padding (RFC 4648 Section 5).
 */
export declare function bytesToBase64Url(bytes: Uint8Array): string;
/**
 * Generates a CSPRNG opaque token encoded as Base64URL (default: 32 bytes / 256 bits).
 */
export declare function generateSecureToken(byteLength?: number): string;
/**
 * Generates a collision-resistant CSPRNG identifier with an optional domain prefix.
 */
export declare function generateId(prefix?: string): string;
/**
 * Computes a SHA-256 hex digest using audited `@noble/hashes/sha2`.
 */
export declare function sha256Hex(input: string | Uint8Array): string;
/**
 * Computes the server-side storage verifier hash for opaque session or verification tokens.
 */
export declare function hashTokenVerifier(rawToken: string): string;
/**
 * Constant-time comparison for byte arrays or UTF-8 strings.
 * Avoids early exits on secret byte mismatches to mitigate timing side-channels.
 */
export declare function constantTimeEqual(a: string | Uint8Array, b: string | Uint8Array): boolean;
//# sourceMappingURL=crypto.d.ts.map