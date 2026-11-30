import type { DeviceInfo } from '../types/common';
/**
 * Validates and normalizes an email address (trim + lowercase, RFC 5321 length limits).
 */
export declare function normalizeAndValidateEmail(rawEmail: string): string;
/**
 * Validates and normalizes an optional display name.
 */
export declare function normalizeName(rawName: string | null | undefined): string | null;
/**
 * Safely copies user/session metadata while stripping prototype-pollution keys.
 */
export declare function sanitizeMetadata(raw: Readonly<Record<string, unknown>> | undefined): Readonly<Record<string, unknown>> | undefined;
/**
 * Lightweight, zero-dependency User-Agent device classifier for multi-device session metadata.
 */
export declare function parseDeviceInfo(userAgent: string | null | undefined): DeviceInfo | null;
//# sourceMappingURL=validators.d.ts.map