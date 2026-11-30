import { SeaAuthAuthenticationError, SeaAuthSecurityError, constantTimeEqual } from 'sea-auth';
import { assertSafeProviderUrl, base64UrlToBytes } from './pkce';

const ALLOWED_OIDC_ALGS = new Set(['RS256', 'ES256', 'PS256']);
const CLOCK_SKEW_SECONDS = 60;

export interface VerifiedOidcClaims {
  readonly sub: string;
  readonly iss: string;
  readonly aud: string | readonly string[];
  readonly exp: number;
  readonly iat?: number;
  readonly nonce?: string;
  readonly email?: string;
  readonly email_verified?: boolean;
  readonly name?: string;
  readonly picture?: string;
  readonly [key: string]: unknown;
}

export interface VerifyOidcIdTokenOptions {
  readonly idToken: string;
  readonly expectedIssuer: string;
  readonly expectedAudience: string;
  readonly expectedNonce: string;
  readonly jwksUri?: string;
  readonly staticKeys?: readonly JsonWebKey[];
  readonly fetchImpl?: typeof fetch;
  readonly allowLocalhost?: boolean;
  readonly nowSeconds?: number;
}

interface JwtHeader {
  readonly alg?: unknown;
  readonly kid?: unknown;
  readonly typ?: unknown;
}

interface JwkWithKid extends JsonWebKey {
  readonly kid?: string;
}

const jwksCache = new Map<string, { readonly keys: readonly JwkWithKid[]; readonly expiresAt: number }>();

function decodeJsonSegment<T>(segment: string): T {
  try {
    const bytes = base64UrlToBytes(segment);
    const json = new TextDecoder().decode(bytes);
    const parsed: unknown = JSON.parse(json);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Not a JSON object');
    }
    return parsed as T;
  } catch {
    throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'Malformed OIDC ID token segment.');
  }
}

function getWebCryptoImportAlgorithm(alg: string, jwk: JsonWebKey): {
  importAlg: RsaHashedImportParams | EcKeyImportParams;
  verifyAlg: AlgorithmIdentifier | RsaPssParams | EcdsaParams;
} {
  if (alg === 'RS256') {
    return {
      importAlg: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      verifyAlg: { name: 'RSASSA-PKCS1-v1_5' },
    };
  }
  if (alg === 'PS256') {
    return {
      importAlg: { name: 'RSA-PSS', hash: 'SHA-256' },
      verifyAlg: { name: 'RSA-PSS', saltLength: 32 },
    };
  }
  if (alg === 'ES256') {
    const crv = jwk.crv ?? 'P-256';
    if (crv !== 'P-256') {
      throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', `Unsupported EC curve "${crv}" for ES256.`);
    }
    return {
      importAlg: { name: 'ECDSA', namedCurve: 'P-256' },
      verifyAlg: { name: 'ECDSA', hash: 'SHA-256' },
    };
  }
  throw new SeaAuthSecurityError('SECURITY_SUSPICIOUS_ACTIVITY', `Disallowed OIDC JWT algorithm "${alg}".`);
}

async function resolveJwksKeys(
  options: VerifyOidcIdTokenOptions,
  forceRefresh = false
): Promise<readonly JwkWithKid[]> {
  if (options.staticKeys && options.staticKeys.length > 0) {
    return options.staticKeys as readonly JwkWithKid[];
  }

  if (!options.jwksUri) {
    throw new SeaAuthAuthenticationError(
      'AUTH_TOKEN_INVALID',
      'OIDC provider is missing jwksUri for ID token signature verification.'
    );
  }

  const nowMs = Date.now();
  const cached = jwksCache.get(options.jwksUri);
  if (!forceRefresh && cached && cached.expiresAt > nowMs) {
    return cached.keys;
  }

  const safeUrl = assertSafeProviderUrl(options.jwksUri, options.allowLocalhost === true);
  const fetchFn = options.fetchImpl ?? globalThis.fetch;
  const response = await fetchFn(safeUrl.toString(), {
    method: 'GET',
    headers: { accept: 'application/json' },
  });

  if (!response.ok) {
    throw new SeaAuthAuthenticationError(
      'AUTH_TOKEN_INVALID',
      `Failed to fetch OIDC JWKS (${response.status}).`
    );
  }

  const body = (await response.json()) as { keys?: unknown };
  if (!Array.isArray(body.keys)) {
    throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'Invalid JWKS document.');
  }

  const keys = body.keys.filter(
    (k): k is JwkWithKid => Boolean(k) && typeof k === 'object'
  );
  jwksCache.set(options.jwksUri, {
    keys,
    expiresAt: nowMs + 5 * 60 * 1000,
  });
  return keys;
}

async function verifySignatureWithKey(
  alg: string,
  jwk: JwkWithKid,
  signingInput: Uint8Array,
  signature: Uint8Array
): Promise<boolean> {
  const { importAlg, verifyAlg } = getWebCryptoImportAlgorithm(alg, jwk);
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    'jwk',
    jwk,
    importAlg,
    false,
    ['verify']
  );
  return globalThis.crypto.subtle.verify(
    verifyAlg,
    cryptoKey,
    signature as BufferSource,
    signingInput as BufferSource
  );
}

/**
 * Cryptographically verifies an OpenID Connect ID Token (JWT):
 * - Enforces asymmetric allowlist (`RS256`, `ES256`, `PS256`); blocks `alg: "none"` & HMAC confusion.
 * - Verifies cryptographic signature against JWKS via Web Crypto API.
 * - Strictly validates `iss`, `aud`, `exp`, `nbf`, `sub`, and constant-time `nonce`.
 */
export async function verifyOidcIdToken(
  options: VerifyOidcIdTokenOptions
): Promise<VerifiedOidcClaims> {
  const parts = options.idToken.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'Invalid JWT compact serialization.');
  }

  const [headerB64, payloadB64, signatureB64] = parts;
  const header = decodeJsonSegment<JwtHeader>(headerB64);

  if (typeof header.alg !== 'string' || !ALLOWED_OIDC_ALGS.has(header.alg)) {
    throw new SeaAuthSecurityError(
      'SECURITY_SUSPICIOUS_ACTIVITY',
      `Disallowed OIDC ID token algorithm: "${String(header.alg)}".`
    );
  }

  const claims = decodeJsonSegment<VerifiedOidcClaims>(payloadB64);
  const nowSec = options.nowSeconds ?? Math.floor(Date.now() / 1000);

  if (typeof claims.sub !== 'string' || claims.sub.trim().length === 0) {
    throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'OIDC ID token missing "sub" claim.');
  }

  // Normalize trailing slash on issuer comparison safely
  const normIss = (v: string) => (v.endsWith('/') ? v.slice(0, -1) : v);
  if (typeof claims.iss !== 'string' || normIss(claims.iss) !== normIss(options.expectedIssuer)) {
    throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'OIDC ID token issuer mismatch.');
  }

  const audMatches = Array.isArray(claims.aud)
    ? claims.aud.includes(options.expectedAudience)
    : claims.aud === options.expectedAudience;
  if (!audMatches) {
    throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'OIDC ID token audience mismatch.');
  }

  if (typeof claims.exp !== 'number' || claims.exp + CLOCK_SKEW_SECONDS < nowSec) {
    throw new SeaAuthAuthenticationError('AUTH_TOKEN_EXPIRED', 'OIDC ID token has expired.');
  }

  if (typeof claims['nbf'] === 'number' && claims['nbf'] - CLOCK_SKEW_SECONDS > nowSec) {
    throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'OIDC ID token is not yet valid.');
  }

  if (typeof claims.nonce !== 'string' || !constantTimeEqual(claims.nonce, options.expectedNonce)) {
    throw new SeaAuthSecurityError('SECURITY_CSRF_FAILED', 'OIDC ID token nonce mismatch.');
  }

  const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  const signature = base64UrlToBytes(signatureB64);
  const kid = typeof header.kid === 'string' ? header.kid : undefined;

  let keys = await resolveJwksKeys(options, false);
  let candidates = kid ? keys.filter((k) => k.kid === kid) : keys;

  if (candidates.length === 0 && kid && !options.staticKeys) {
    keys = await resolveJwksKeys(options, true);
    candidates = keys.filter((k) => k.kid === kid);
  }

  if (candidates.length === 0) {
    throw new SeaAuthAuthenticationError(
      'AUTH_TOKEN_INVALID',
      'No matching signing key found in OIDC JWKS.'
    );
  }

  let verified = false;
  for (const key of candidates) {
    try {
      if (await verifySignatureWithKey(header.alg, key, signingInput, signature)) {
        verified = true;
        break;
      }
    } catch {
      // Try next candidate key if multiple match
    }
  }

  if (!verified) {
    throw new SeaAuthAuthenticationError(
      'AUTH_TOKEN_INVALID',
      'OIDC ID token cryptographic signature verification failed.'
    );
  }

  return claims;
}
