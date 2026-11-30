import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';

const BASE64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/**
 * Generates cryptographically secure random bytes using Web Standard Crypto API.
 */
export function generateRandomBytes(length: number): Uint8Array {
  if (!Number.isInteger(length) || length <= 0 || length > 65536) {
    throw new RangeError(`Invalid random byte length: ${length}`);
  }
  const bytes = new Uint8Array(length);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}

/**
 * Encodes raw bytes to standard Base64 without relying on Node.js Buffer.
 */
export function bytesToBase64(bytes: Uint8Array, pad = true): string {
  let result = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i] ?? 0;
    const b = bytes[i + 1] ?? 0;
    const c = bytes[i + 2] ?? 0;
    const triple = (a << 16) | (b << 8) | c;

    result += BASE64_CHARS[(triple >> 18) & 63];
    result += BASE64_CHARS[(triple >> 12) & 63];
    if (i + 1 < bytes.length) {
      result += BASE64_CHARS[(triple >> 6) & 63];
    } else if (pad) {
      result += '=';
    }
    if (i + 2 < bytes.length) {
      result += BASE64_CHARS[triple & 63];
    } else if (pad) {
      result += '=';
    }
  }
  return result;
}

/**
 * Decodes standard or unpadded Base64 into bytes without relying on Node.js Buffer.
 */
export function base64ToBytes(input: string): Uint8Array {
  const cleaned = input.replace(/=+$/, '');
  if (cleaned.length % 4 === 1) {
    throw new Error('Invalid base64 string length.');
  }
  const outputLength = Math.floor((cleaned.length * 3) / 4);
  const bytes = new Uint8Array(outputLength);
  let byteIndex = 0;

  for (let i = 0; i < cleaned.length; i += 4) {
    const c0 = BASE64_CHARS.indexOf(cleaned[i] ?? '');
    const c1 = BASE64_CHARS.indexOf(cleaned[i + 1] ?? '');
    const c2 = i + 2 < cleaned.length ? BASE64_CHARS.indexOf(cleaned[i + 2] ?? '') : 0;
    const c3 = i + 3 < cleaned.length ? BASE64_CHARS.indexOf(cleaned[i + 3] ?? '') : 0;

    if (c0 === -1 || c1 === -1 || (i + 2 < cleaned.length && c2 === -1) || (i + 3 < cleaned.length && c3 === -1)) {
      throw new Error('Invalid base64 character.');
    }

    const triple = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
    if (byteIndex < outputLength) bytes[byteIndex++] = (triple >> 16) & 0xff;
    if (byteIndex < outputLength) bytes[byteIndex++] = (triple >> 8) & 0xff;
    if (byteIndex < outputLength) bytes[byteIndex++] = triple & 0xff;
  }

  return bytes;
}

/**
 * Encodes bytes into URL-safe Base64 without padding (RFC 4648 Section 5).
 */
export function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes, false).replace(/\+/g, '-').replace(/\//g, '_');
}

/**
 * Generates a CSPRNG opaque token encoded as Base64URL (default: 32 bytes / 256 bits).
 */
export function generateSecureToken(byteLength = 32): string {
  return bytesToBase64Url(generateRandomBytes(byteLength));
}

/**
 * Generates a collision-resistant CSPRNG identifier with an optional domain prefix.
 */
export function generateId(prefix?: string): string {
  const randomPart = bytesToHex(generateRandomBytes(16));
  return prefix ? `${prefix}_${randomPart}` : randomPart;
}

/**
 * Computes a SHA-256 hex digest using audited `@noble/hashes/sha2`.
 */
export function sha256Hex(input: string | Uint8Array): string {
  const data = typeof input === 'string' ? utf8ToBytes(input) : input;
  return bytesToHex(sha256(data));
}

/**
 * Computes the server-side storage verifier hash for opaque session or verification tokens.
 */
export function hashTokenVerifier(rawToken: string): string {
  return sha256Hex(rawToken);
}

/**
 * Constant-time comparison for byte arrays or UTF-8 strings.
 * Avoids early exits on secret byte mismatches to mitigate timing side-channels.
 */
export function constantTimeEqual(
  a: string | Uint8Array,
  b: string | Uint8Array
): boolean {
  const bytesA = typeof a === 'string' ? utf8ToBytes(a) : a;
  const bytesB = typeof b === 'string' ? utf8ToBytes(b) : b;

  const maxLen = Math.max(bytesA.length, bytesB.length);
  let diff = bytesA.length ^ bytesB.length;

  for (let i = 0; i < maxLen; i += 1) {
    const byteA = i < bytesA.length ? (bytesA[i] ?? 0) : 0;
    const byteB = i < bytesB.length ? (bytesB[i] ?? 0) : 0;
    diff |= byteA ^ byteB;
  }

  return diff === 0;
}
