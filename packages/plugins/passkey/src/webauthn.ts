import {
  SeaAuthAuthenticationError,
  SeaAuthSecurityError,
  base64ToBytes,
  constantTimeEqual,
} from 'sea-auth';

export type PasskeyAlgorithm = -7 | -257; // COSE: -7 = ES256 (P-256), -257 = RS256

export interface ParsedClientData {
  readonly type: string;
  readonly challenge: string;
  readonly origin: string;
  readonly crossOrigin?: boolean;
}

export interface ParsedAuthenticatorData {
  readonly rpIdHash: Uint8Array;
  readonly flags: number;
  readonly userPresent: boolean;
  readonly userVerified: boolean;
  readonly backupEligible: boolean;
  readonly backupState: boolean;
  readonly signCount: number;
}

export function base64UrlToBytes(input: string): Uint8Array {
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  return base64ToBytes(normalized);
}

/**
 * Verifies W3C WebAuthn `clientDataJSON` bytes against expected ceremony type, challenge, and origin allowlist.
 */
export function verifyClientDataJSON(params: {
  readonly clientDataJSONBase64Url: string;
  readonly expectedType: 'webauthn.create' | 'webauthn.get';
  readonly expectedChallenge: string;
  readonly expectedOrigins: readonly string[];
}): { readonly rawBytes: Uint8Array; readonly parsed: ParsedClientData } {
  const rawBytes = base64UrlToBytes(params.clientDataJSONBase64Url);
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(rawBytes));
  } catch {
    throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'Malformed WebAuthn clientDataJSON.');
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'Invalid WebAuthn clientDataJSON object.');
  }

  const data = parsed as Record<string, unknown>;
  if (data['type'] !== params.expectedType) {
    throw new SeaAuthAuthenticationError(
      'AUTH_TOKEN_INVALID',
      `Unexpected WebAuthn ceremony type "${String(data['type'])}".`
    );
  }

  if (typeof data['challenge'] !== 'string' || !constantTimeEqual(data['challenge'], params.expectedChallenge)) {
    throw new SeaAuthSecurityError('SECURITY_CSRF_FAILED', 'WebAuthn challenge mismatch.');
  }

  if (typeof data['origin'] !== 'string' || !params.expectedOrigins.includes(data['origin'])) {
    throw new SeaAuthSecurityError(
      'SECURITY_ORIGIN_NOT_TRUSTED',
      `WebAuthn origin "${String(data['origin'])}" is not in expectedOrigins.`
    );
  }

  return {
    rawBytes,
    parsed: {
      type: params.expectedType,
      challenge: data['challenge'],
      origin: data['origin'],
      ...(typeof data['crossOrigin'] === 'boolean' ? { crossOrigin: data['crossOrigin'] } : {}),
    },
  };
}

/**
 * Parses and validates W3C WebAuthn binary `authenticatorData` (`rpIdHash` + `flags` + `signCount`).
 */
export async function verifyAuthenticatorData(params: {
  readonly authenticatorDataBase64Url: string;
  readonly expectedRpId: string;
  readonly requireUserVerification: boolean;
}): Promise<{ readonly rawBytes: Uint8Array; readonly parsed: ParsedAuthenticatorData }> {
  const rawBytes = base64UrlToBytes(params.authenticatorDataBase64Url);
  if (rawBytes.length < 37) {
    throw new SeaAuthAuthenticationError(
      'AUTH_TOKEN_INVALID',
      'WebAuthn authenticatorData is shorter than the required 37 bytes.'
    );
  }

  const rpIdHash = rawBytes.slice(0, 32);
  const expectedHash = new Uint8Array(
    await globalThis.crypto.subtle.digest('SHA-256', new TextEncoder().encode(params.expectedRpId))
  );

  if (!constantTimeEqual(rpIdHash, expectedHash)) {
    throw new SeaAuthSecurityError('SECURITY_ORIGIN_NOT_TRUSTED', 'WebAuthn RP ID hash mismatch.');
  }

  const flags = rawBytes[32] ?? 0;
  const userPresent = (flags & 0x01) !== 0;
  const userVerified = (flags & 0x04) !== 0;
  const backupEligible = (flags & 0x08) !== 0;
  const backupState = (flags & 0x10) !== 0;

  if (!userPresent) {
    throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'WebAuthn User Presence (UP) flag is not set.');
  }

  if (params.requireUserVerification && !userVerified) {
    throw new SeaAuthAuthenticationError(
      'AUTH_TOKEN_INVALID',
      'WebAuthn User Verification (UV) flag is required.'
    );
  }

  const view = new DataView(rawBytes.buffer, rawBytes.byteOffset, rawBytes.byteLength);
  const signCount = view.getUint32(33, false);

  return {
    rawBytes,
    parsed: {
      rpIdHash,
      flags,
      userPresent,
      userVerified,
      backupEligible,
      backupState,
      signCount,
    },
  };
}

/**
 * Converts ASN.1 DER encoded ECDSA P-256 signature (used by WebAuthn authenticators)
 * into IEEE P1363 raw 64-byte `(r || s)` format expected by Web Crypto `ECDSA`.
 */
export function normalizeEcdsaP256Signature(signature: Uint8Array): Uint8Array {
  // Distinguish ASN.1 DER SEQUENCE { INTEGER r, INTEGER s } from raw 64-byte IEEE P1363 `(r || s)`.
  // A random raw 64-byte P1363 signature has a 1/256 chance of starting with 0x30, so validate
  // the DER length and first INTEGER tag before attempting DER decoding.
  const looksLikeDerSequence =
    signature.length >= 8 &&
    signature[0] === 0x30 &&
    signature[1] === signature.length - 2 &&
    signature[2] === 0x02;

  if (signature.length === 64 && !looksLikeDerSequence) {
    return signature;
  }

  // ASN.1 SEQUENCE { INTEGER r, INTEGER s }
  if (signature[0] !== 0x30) {
    throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'Invalid ECDSA signature encoding.');
  }

  let offset = 2;
  if ((signature[1] ?? 0) & 0x80) {
    offset = 2 + ((signature[1] ?? 0) & 0x7f);
  }

  if (signature[offset] !== 0x02) {
    throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'Invalid ASN.1 ECDSA r component.');
  }
  const rLen = signature[offset + 1] ?? 0;
  const rBytes = signature.slice(offset + 2, offset + 2 + rLen);
  offset += 2 + rLen;

  if (signature[offset] !== 0x02) {
    throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'Invalid ASN.1 ECDSA s component.');
  }
  const sLen = signature[offset + 1] ?? 0;
  const sBytes = signature.slice(offset + 2, offset + 2 + sLen);

  const toFixed32 = (input: Uint8Array): Uint8Array => {
    let trimmed = input;
    while (trimmed.length > 32 && trimmed[0] === 0x00) {
      trimmed = trimmed.slice(1);
    }
    if (trimmed.length > 32) {
      throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'ECDSA coordinate exceeds 32 bytes.');
    }
    const out = new Uint8Array(32);
    out.set(trimmed, 32 - trimmed.length);
    return out;
  };

  const out = new Uint8Array(64);
  out.set(toFixed32(rBytes), 0);
  out.set(toFixed32(sBytes), 32);
  return out;
}

/**
 * Cryptographically verifies a WebAuthn assertion signature over `authenticatorData || SHA-256(clientDataJSON)`
 * using Web Crypto API (`ES256` P-256 or `RS256` RSASSA-PKCS1-v1_5).
 */
export async function verifyWebAuthnAssertionSignature(params: {
  readonly publicKeySpkiBase64Url: string;
  readonly algorithm: PasskeyAlgorithm;
  readonly authenticatorDataBytes: Uint8Array;
  readonly clientDataBytes: Uint8Array;
  readonly signatureBase64Url: string;
}): Promise<boolean> {
  const spkiBytes = base64UrlToBytes(params.publicKeySpkiBase64Url);
  const rawSig = base64UrlToBytes(params.signatureBase64Url);
  const clientDataHash = new Uint8Array(
    await globalThis.crypto.subtle.digest('SHA-256', params.clientDataBytes as BufferSource)
  );

  const signedPayload = new Uint8Array(params.authenticatorDataBytes.length + clientDataHash.length);
  signedPayload.set(params.authenticatorDataBytes, 0);
  signedPayload.set(clientDataHash, params.authenticatorDataBytes.length);

  if (params.algorithm === -7) {
    const cryptoKey = await globalThis.crypto.subtle.importKey(
      'spki',
      spkiBytes as BufferSource,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
    const p1363Sig = normalizeEcdsaP256Signature(rawSig);
    return globalThis.crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      cryptoKey,
      p1363Sig as BufferSource,
      signedPayload as BufferSource
    );
  }

  if (params.algorithm === -257) {
    const cryptoKey = await globalThis.crypto.subtle.importKey(
      'spki',
      spkiBytes as BufferSource,
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify']
    );
    return globalThis.crypto.subtle.verify(
      { name: 'RSASSA-PKCS1-v1_5' },
      cryptoKey,
      rawSig as BufferSource,
      signedPayload as BufferSource
    );
  }

  throw new SeaAuthAuthenticationError(
    'AUTH_TOKEN_INVALID',
    `Unsupported WebAuthn COSE algorithm "${String(params.algorithm)}".`
  );
}
