import {
  SeaAuthSecurityError,
  base64ToBytes,
  bytesToBase64Url,
  constantTimeEqual,
  generateSecureToken,
} from 'sea-auth';

export interface PkcePair {
  readonly codeVerifier: string;
  readonly codeChallenge: string;
  readonly codeChallengeMethod: 'S256';
}

/**
 * Decodes RFC 4648 Section 5 Base64URL string into raw bytes.
 */
export function base64UrlToBytes(input: string): Uint8Array {
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  return base64ToBytes(normalized);
}

/**
 * Computes RFC 7636 PKCE S256 `code_challenge` from `code_verifier` via Web Crypto SHA-256.
 */
export async function computePkceChallengeS256(codeVerifier: string): Promise<string> {
  const data = new TextEncoder().encode(codeVerifier);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', data);
  return bytesToBase64Url(new Uint8Array(digest));
}

/**
 * Generates a high-entropy 256-bit PKCE S256 verifier/challenge pair.
 */
export async function generatePkcePair(): Promise<PkcePair> {
  const codeVerifier = generateSecureToken(32); // 43 chars Base64URL (>= RFC 7636 minimum)
  const codeChallenge = await computePkceChallengeS256(codeVerifier);
  return {
    codeVerifier,
    codeChallenge,
    codeChallengeMethod: 'S256',
  };
}

/**
 * Constant-time verification of a PKCE S256 verifier against a challenge.
 */
export async function verifyPkceS256(
  codeVerifier: string,
  expectedChallenge: string
): Promise<boolean> {
  const actual = await computePkceChallengeS256(codeVerifier);
  return constantTimeEqual(actual, expectedChallenge);
}

const PRIVATE_IPV4_PATTERNS = [
  /^127\./,
  /^10\./,
  /^169\.254\./,
  /^192\.168\./,
  /^172\.(1[6-9]|2\d|3[0-1])\./,
  /^0\./,
];

/**
 * Validates outbound OAuth/OIDC provider URLs (token, userinfo, JWKS) against SSRF:
 * enforces HTTPS and blocks loopback, link-local metadata (`169.254.169.254`), and private ranges.
 */
export function assertSafeProviderUrl(
  rawUrl: string,
  allowLocalhost = false
): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new SeaAuthSecurityError(
      'SECURITY_ORIGIN_NOT_TRUSTED',
      `Invalid OAuth provider URL: "${rawUrl}".`
    );
  }

  const host = parsed.hostname.toLowerCase();
  const isLoopback = host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]';

  if (parsed.protocol !== 'https:') {
    if (!(allowLocalhost && parsed.protocol === 'http:' && isLoopback)) {
      throw new SeaAuthSecurityError(
        'SECURITY_ORIGIN_NOT_TRUSTED',
        `OAuth provider endpoint must use HTTPS: "${parsed.origin}".`
      );
    }
  }

  if (parsed.username !== '' || parsed.password !== '') {
    throw new SeaAuthSecurityError(
      'SECURITY_ORIGIN_NOT_TRUSTED',
      'OAuth provider URL must not contain embedded credentials.'
    );
  }

  if (isLoopback && !allowLocalhost) {
    throw new SeaAuthSecurityError(
      'SECURITY_ORIGIN_NOT_TRUSTED',
      'OAuth provider URL cannot target loopback addresses.'
    );
  }

  if (!isLoopback) {
    for (const pattern of PRIVATE_IPV4_PATTERNS) {
      if (pattern.test(host)) {
        throw new SeaAuthSecurityError(
          'SECURITY_ORIGIN_NOT_TRUSTED',
          'OAuth provider URL cannot target private or link-local metadata networks.'
        );
      }
    }
    if (host.startsWith('fc') || host.startsWith('fd') || host.startsWith('fe80:') || host === '[::]') {
      throw new SeaAuthSecurityError(
        'SECURITY_ORIGIN_NOT_TRUSTED',
        'OAuth provider URL cannot target private IPv6 ranges.'
      );
    }
  }

  return parsed;
}
