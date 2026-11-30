import { argon2idAsync } from '@noble/hashes/argon2.js';
import { utf8ToBytes } from '@noble/hashes/utils.js';
import {
  OWASP_ARGON2ID_DEFAULTS,
  OWASP_ARGON2ID_MINIMUMS,
} from '../config/config';
import { SeaAuthConfigError, SeaAuthValidationError } from '../errors/sea-auth-error';
import type { MaybePromise } from '../types/common';
import {
  base64ToBytes,
  bytesToBase64,
  constantTimeEqual,
  generateRandomBytes,
} from './crypto';

export interface Argon2idParams {
  /** Memory cost in KiB (OWASP baseline: 19456 = 19 MiB). */
  readonly memoryCost: number;
  /** Iteration count (OWASP baseline: 2). */
  readonly timeCost: number;
  /** Degree of parallelism (OWASP baseline: 1). */
  readonly parallelism: number;
  /** Output hash length in bytes (OWASP baseline: 32). */
  readonly hashLength: number;
}

export interface PasswordHasher {
  readonly algorithm: string;
  hash(password: string): MaybePromise<string>;
  verify(password: string, encodedHash: string): MaybePromise<boolean>;
  needsRehash(encodedHash: string): boolean;
}

export interface PasswordPolicyRules {
  readonly minLength: number;
  readonly maxLength: number;
  readonly requireUppercase: boolean;
  readonly requireLowercase: boolean;
  readonly requireNumber: boolean;
  readonly requireSymbol: boolean;
  readonly customValidator?: (password: string) => MaybePromise<string | void>;
}

interface ParsedPhcArgon2id {
  readonly version: number;
  readonly memoryCost: number;
  readonly timeCost: number;
  readonly parallelism: number;
  readonly salt: Uint8Array;
  readonly hash: Uint8Array;
}

const SALT_LENGTH_BYTES = 16;
const ARGON2_VERSION = 19;

/**
 * Parses a standard PHC Argon2id string:
 * `$argon2id$v=19$m=19456,t=2,p=1$<b64salt>$<b64hash>`
 */
function parsePhcArgon2id(encoded: string): ParsedPhcArgon2id | null {
  const parts = encoded.split('$');
  // Expected: ['', 'argon2id', 'v=19', 'm=...,t=...,p=...', '<salt>', '<hash>']
  if (parts.length !== 6) return null;
  if (parts[0] !== '' || parts[1] !== 'argon2id') return null;

  const versionPart = parts[2];
  const paramsPart = parts[3];
  const saltPart = parts[4];
  const hashPart = parts[5];
  if (!versionPart || !paramsPart || !saltPart || !hashPart) return null;

  const versionMatch = /^v=(\d+)$/.exec(versionPart);
  if (!versionMatch || !versionMatch[1]) return null;
  const version = Number(versionMatch[1]);
  if (version !== ARGON2_VERSION) return null;

  const paramMatch = /^m=(\d+),t=(\d+),p=(\d+)$/.exec(paramsPart);
  if (!paramMatch || !paramMatch[1] || !paramMatch[2] || !paramMatch[3]) return null;

  const memoryCost = Number(paramMatch[1]);
  const timeCost = Number(paramMatch[2]);
  const parallelism = Number(paramMatch[3]);

  if (
    !Number.isSafeInteger(memoryCost) ||
    !Number.isSafeInteger(timeCost) ||
    !Number.isSafeInteger(parallelism) ||
    memoryCost < 8 ||
    timeCost < 1 ||
    parallelism < 1
  ) {
    return null;
  }

  try {
    const salt = base64ToBytes(saltPart);
    const hash = base64ToBytes(hashPart);
    if (salt.length < 8 || hash.length < 16) return null;
    return { version, memoryCost, timeCost, parallelism, salt, hash };
  } catch {
    return null;
  }
}

/**
 * Default OWASP-aligned Argon2id password hasher backed by audited `@noble/hashes/argon2`.
 * Outputs standard PHC format compatible with native argon2 implementations.
 */
export class Argon2idPasswordHasher implements PasswordHasher {
  public readonly algorithm = 'argon2id' as const;
  private readonly params: Argon2idParams;

  public constructor(params: Partial<Argon2idParams> = {}) {
    const resolved: Argon2idParams = {
      memoryCost: params.memoryCost ?? OWASP_ARGON2ID_DEFAULTS.memoryCost,
      timeCost: params.timeCost ?? OWASP_ARGON2ID_DEFAULTS.timeCost,
      parallelism: params.parallelism ?? OWASP_ARGON2ID_DEFAULTS.parallelism,
      hashLength: params.hashLength ?? OWASP_ARGON2ID_DEFAULTS.hashLength,
    };

    if (
      resolved.memoryCost < OWASP_ARGON2ID_MINIMUMS.memoryCost ||
      resolved.timeCost < OWASP_ARGON2ID_MINIMUMS.timeCost ||
      resolved.parallelism < OWASP_ARGON2ID_MINIMUMS.parallelism ||
      resolved.hashLength < OWASP_ARGON2ID_MINIMUMS.hashLength
    ) {
      throw new SeaAuthConfigError(
        'CONFIG_PASSWORD_POLICY_INVALID',
        'Argon2id hasher parameters fall below OWASP minimum security thresholds.'
      );
    }

    this.params = Object.freeze(resolved);
  }

  public async hash(password: string): Promise<string> {
    const salt = generateRandomBytes(SALT_LENGTH_BYTES);
    const derived = await argon2idAsync(utf8ToBytes(password), salt, {
      m: this.params.memoryCost,
      t: this.params.timeCost,
      p: this.params.parallelism,
      dkLen: this.params.hashLength,
      version: ARGON2_VERSION,
    });

    const saltB64 = bytesToBase64(salt, false);
    const hashB64 = bytesToBase64(derived, false);
    return `$argon2id$v=${ARGON2_VERSION}$m=${this.params.memoryCost},t=${this.params.timeCost},p=${this.params.parallelism}$${saltB64}$${hashB64}`;
  }

  public async verify(password: string, encodedHash: string): Promise<boolean> {
    const parsed = parsePhcArgon2id(encodedHash);
    if (!parsed) {
      return false;
    }

    try {
      const candidate = await argon2idAsync(utf8ToBytes(password), parsed.salt, {
        m: parsed.memoryCost,
        t: parsed.timeCost,
        p: parsed.parallelism,
        dkLen: parsed.hash.length,
        version: parsed.version,
      });
      return constantTimeEqual(candidate, parsed.hash);
    } catch {
      return false;
    }
  }

  public needsRehash(encodedHash: string): boolean {
    const parsed = parsePhcArgon2id(encodedHash);
    if (!parsed) return true;
    return (
      parsed.memoryCost !== this.params.memoryCost ||
      parsed.timeCost !== this.params.timeCost ||
      parsed.parallelism !== this.params.parallelism ||
      parsed.hash.length !== this.params.hashLength
    );
  }
}

export function createArgon2idHasher(params?: Partial<Argon2idParams>): Argon2idPasswordHasher {
  return new Argon2idPasswordHasher(params);
}

/**
 * Validates a plaintext password against the configured Sea Auth password policy.
 * Enforces maxLength to prevent memory/CPU DoS during hashing.
 */
export async function validatePasswordPolicy(
  password: string,
  rules: PasswordPolicyRules
): Promise<void> {
  if (typeof password !== 'string') {
    throw new SeaAuthValidationError('VALIDATION_WEAK_PASSWORD', 'Password must be a string.');
  }

  if (password.length < rules.minLength) {
    throw new SeaAuthValidationError(
      'VALIDATION_WEAK_PASSWORD',
      `Password must be at least ${rules.minLength} characters long.`
    );
  }

  if (password.length > rules.maxLength) {
    throw new SeaAuthValidationError(
      'VALIDATION_WEAK_PASSWORD',
      `Password must not exceed ${rules.maxLength} characters.`
    );
  }

  if (rules.requireUppercase && !/[A-Z]/.test(password)) {
    throw new SeaAuthValidationError(
      'VALIDATION_WEAK_PASSWORD',
      'Password must include at least one uppercase letter.'
    );
  }

  if (rules.requireLowercase && !/[a-z]/.test(password)) {
    throw new SeaAuthValidationError(
      'VALIDATION_WEAK_PASSWORD',
      'Password must include at least one lowercase letter.'
    );
  }

  if (rules.requireNumber && !/[0-9]/.test(password)) {
    throw new SeaAuthValidationError(
      'VALIDATION_WEAK_PASSWORD',
      'Password must include at least one numeric digit.'
    );
  }

  if (rules.requireSymbol && !/[^A-Za-z0-9\s]/.test(password)) {
    throw new SeaAuthValidationError(
      'VALIDATION_WEAK_PASSWORD',
      'Password must include at least one special character.'
    );
  }

  if (rules.customValidator) {
    const customReason = await rules.customValidator(password);
    if (typeof customReason === 'string' && customReason.trim().length > 0) {
      throw new SeaAuthValidationError('VALIDATION_WEAK_PASSWORD', customReason);
    }
  }
}
