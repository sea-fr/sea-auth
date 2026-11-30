export type TotpAlgorithm = 'SHA-1' | 'SHA-256' | 'SHA-512';
export interface TotpOptions {
    readonly digits?: 6 | 8;
    readonly period?: number;
    readonly algorithm?: TotpAlgorithm;
    readonly timestampMs?: number;
}
/**
 * RFC 4648 Base32 encoding (unpadded, uppercase) for authenticator app secrets.
 */
export declare function encodeBase32(bytes: Uint8Array): string;
/**
 * RFC 4648 Base32 decoding.
 */
export declare function decodeBase32(input: string): Uint8Array;
/**
 * Generates a 160-bit CSPRNG Base32 TOTP secret (RFC 4226 / RFC 6238 recommended entropy).
 */
export declare function generateTotpSecret(byteLength?: number): string;
/**
 * Computes RFC 4226 HOTP code for a 64-bit counter using Web Crypto HMAC.
 */
export declare function generateHotp(secretBase32: string, counter: number, options?: {
    readonly digits?: 6 | 8;
    readonly algorithm?: TotpAlgorithm;
}): Promise<string>;
/**
 * Computes RFC 6238 TOTP code for the current (or provided) timestamp.
 */
export declare function generateTotp(secretBase32: string, options?: TotpOptions): Promise<{
    readonly code: string;
    readonly step: number;
}>;
/**
 * Verifies a TOTP code across `[-window, +window]` steps using constant-time equality.
 * Returns the matched `step` so callers can strictly reject replayed codes (`step <= lastUsedStep`).
 */
export declare function verifyTotp(secretBase32: string, candidateCode: string, options?: TotpOptions & {
    readonly window?: number;
}): Promise<{
    readonly valid: boolean;
    readonly step?: number;
}>;
/**
 * Builds an authenticator-app-compatible `otpauth://totp/...` URI.
 */
export declare function buildTotpUri(params: {
    readonly issuer: string;
    readonly accountName: string;
    readonly secret: string;
    readonly digits?: 6 | 8;
    readonly period?: number;
    readonly algorithm?: TotpAlgorithm;
}): string;
/**
 * Encrypts a TOTP secret using AES-256-GCM before storage at rest.
 */
export declare function encryptTotpSecret(plaintextSecret: string, masterSecret: string): Promise<string>;
/**
 * Decrypts an AES-256-GCM encrypted TOTP secret.
 */
export declare function decryptTotpSecret(ciphertext: string, masterSecret: string): Promise<string>;
//# sourceMappingURL=totp.d.ts.map