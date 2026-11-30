import {
  base64ToBytes,
  bytesToBase64,
  constantTimeEqual,
  generateRandomBytes,
} from 'sea-auth';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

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
export function encodeBase32(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let output = '';

  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }

  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }

  return output;
}

/**
 * RFC 4648 Base32 decoding.
 */
export function decodeBase32(input: string): Uint8Array {
  const cleaned = input.toUpperCase().replace(/[\s=-]+/g, '');
  const output = new Uint8Array(Math.floor((cleaned.length * 5) / 8));
  let bits = 0;
  let value = 0;
  let index = 0;

  for (const ch of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) {
      throw new Error(`Invalid Base32 character: "${ch}".`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      output[index++] = (value >>> (bits - 8)) & 0xff;
      bits -= 8;
    }
  }

  return output.slice(0, index);
}

/**
 * Generates a 160-bit CSPRNG Base32 TOTP secret (RFC 4226 / RFC 6238 recommended entropy).
 */
export function generateTotpSecret(byteLength = 20): string {
  return encodeBase32(generateRandomBytes(byteLength));
}

/**
 * Computes RFC 4226 HOTP code for a 64-bit counter using Web Crypto HMAC.
 */
export async function generateHotp(
  secretBase32: string,
  counter: number,
  options: { readonly digits?: 6 | 8; readonly algorithm?: TotpAlgorithm } = {}
): Promise<string> {
  const digits = options.digits ?? 6;
  const algorithm = options.algorithm ?? 'SHA-1';
  const keyBytes = decodeBase32(secretBase32);

  const counterBuf = new ArrayBuffer(8);
  const view = new DataView(counterBuf);
  const high = Math.floor(counter / 0x100000000);
  const low = counter >>> 0;
  view.setUint32(0, high, false);
  view.setUint32(4, low, false);

  const key = await globalThis.crypto.subtle.importKey(
    'raw',
    keyBytes as BufferSource,
    { name: 'HMAC', hash: algorithm },
    false,
    ['sign']
  );

  const hmac = new Uint8Array(
    await globalThis.crypto.subtle.sign('HMAC', key, counterBuf)
  );
  const offset = (hmac[hmac.length - 1] ?? 0) & 0x0f;
  const binary =
    (((hmac[offset] ?? 0) & 0x7f) << 24) |
    (((hmac[offset + 1] ?? 0) & 0xff) << 16) |
    (((hmac[offset + 2] ?? 0) & 0xff) << 8) |
    ((hmac[offset + 3] ?? 0) & 0xff);

  const otp = binary % 10 ** digits;
  return String(otp).padStart(digits, '0');
}

/**
 * Computes RFC 6238 TOTP code for the current (or provided) timestamp.
 */
export async function generateTotp(
  secretBase32: string,
  options: TotpOptions = {}
): Promise<{ readonly code: string; readonly step: number }> {
  const period = options.period ?? 30;
  const nowMs = options.timestampMs ?? Date.now();
  const step = Math.floor(nowMs / 1000 / period);
  const code = await generateHotp(secretBase32, step, {
    ...(options.digits !== undefined ? { digits: options.digits } : {}),
    ...(options.algorithm !== undefined ? { algorithm: options.algorithm } : {}),
  });
  return { code, step };
}

/**
 * Verifies a TOTP code across `[-window, +window]` steps using constant-time equality.
 * Returns the matched `step` so callers can strictly reject replayed codes (`step <= lastUsedStep`).
 */
export async function verifyTotp(
  secretBase32: string,
  candidateCode: string,
  options: TotpOptions & { readonly window?: number } = {}
): Promise<{ readonly valid: boolean; readonly step?: number }> {
  const digits = options.digits ?? 6;
  const period = options.period ?? 30;
  const windowSize = options.window ?? 1;
  const nowMs = options.timestampMs ?? Date.now();
  const normalized = candidateCode.trim().replace(/\s+/g, '');

  if (normalized.length !== digits || !/^\d+$/.test(normalized)) {
    return { valid: false };
  }

  const baseStep = Math.floor(nowMs / 1000 / period);
  let matchedStep: number | undefined;

  for (let delta = -windowSize; delta <= windowSize; delta += 1) {
    const step = baseStep + delta;
    if (step < 0) continue;
    const expected = await generateHotp(secretBase32, step, {
      digits,
      ...(options.algorithm !== undefined ? { algorithm: options.algorithm } : {}),
    });
    if (constantTimeEqual(normalized, expected)) {
      matchedStep = step;
    }
  }

  return matchedStep !== undefined ? { valid: true, step: matchedStep } : { valid: false };
}

/**
 * Builds an authenticator-app-compatible `otpauth://totp/...` URI.
 */
export function buildTotpUri(params: {
  readonly issuer: string;
  readonly accountName: string;
  readonly secret: string;
  readonly digits?: 6 | 8;
  readonly period?: number;
  readonly algorithm?: TotpAlgorithm;
}): string {
  const algMap: Record<TotpAlgorithm, string> = {
    'SHA-1': 'SHA1',
    'SHA-256': 'SHA256',
    'SHA-512': 'SHA512',
  };
  const label = `${encodeURIComponent(params.issuer)}:${encodeURIComponent(params.accountName)}`;
  const url = new URL(`otpauth://totp/${label}`);
  url.searchParams.set('secret', params.secret);
  url.searchParams.set('issuer', params.issuer);
  url.searchParams.set('algorithm', algMap[params.algorithm ?? 'SHA-1']);
  url.searchParams.set('digits', String(params.digits ?? 6));
  url.searchParams.set('period', String(params.period ?? 30));
  return url.toString();
}

async function deriveAesGcmKey(masterSecret: string): Promise<CryptoKey> {
  const digest = await globalThis.crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(`sea-auth:2fa:aes-256-gcm:${masterSecret}`)
  );
  return globalThis.crypto.subtle.importKey('raw', digest, { name: 'AES-GCM' }, false, [
    'encrypt',
    'decrypt',
  ]);
}

/**
 * Encrypts a TOTP secret using AES-256-GCM before storage at rest.
 */
export async function encryptTotpSecret(plaintextSecret: string, masterSecret: string): Promise<string> {
  const key = await deriveAesGcmKey(masterSecret);
  const iv = generateRandomBytes(12);
  const encrypted = await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource },
    key,
    new TextEncoder().encode(plaintextSecret)
  );
  return `v1:${bytesToBase64(iv)}:${bytesToBase64(new Uint8Array(encrypted))}`;
}

/**
 * Decrypts an AES-256-GCM encrypted TOTP secret.
 */
export async function decryptTotpSecret(ciphertext: string, masterSecret: string): Promise<string> {
  const parts = ciphertext.split(':');
  if (parts.length !== 3 || parts[0] !== 'v1' || !parts[1] || !parts[2]) {
    throw new Error('Invalid encrypted TOTP secret payload.');
  }
  const key = await deriveAesGcmKey(masterSecret);
  const iv = base64ToBytes(parts[1]);
  const data = base64ToBytes(parts[2]);
  const decrypted = await globalThis.crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: iv as BufferSource },
    key,
    data as BufferSource
  );
  return new TextDecoder().decode(decrypted);
}
