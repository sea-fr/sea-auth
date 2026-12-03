import {
  SeaAuthAuthenticationError,
  SeaAuthSecurityError,
  base64ToBytes,
  bytesToBase64Url,
  generateId,
} from 'sea-auth';
import type {
  JwtAccessTokenClaims,
  JwtSigningAlgorithm,
  ManagedSigningKey,
  PublicJsonWebKey,
  RemoteJwksVerifierOptions,
} from './types';

const ALLOWED_JWT_ALGS = new Set<JwtSigningAlgorithm>(['EdDSA', 'ES256']);
const PRIVATE_IPV4_PATTERNS = [
  /^127\./,
  /^10\./,
  /^169\.254\./,
  /^192\.168\./,
  /^172\.(1[6-9]|2\d|3[0-1])\./,
  /^0\./,
];

function decodeBase64Url(input: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(input)) {
    throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'Invalid Base64URL encoding in JWT.');
  }
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  return base64ToBytes(normalized);
}

function encodeJsonBase64Url(value: unknown): string {
  const json = JSON.stringify(value);
  return bytesToBase64Url(new TextEncoder().encode(json));
}

function decodeJsonSegment(segment: string, label: string): Record<string, unknown> {
  try {
    const bytes = decodeBase64Url(segment);
    const json = new TextDecoder().decode(bytes);
    const parsed: unknown = JSON.parse(json);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Segment is not a JSON object');
    }
    return parsed as Record<string, unknown>;
  } catch {
    throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', `Malformed JWT ${label} segment.`);
  }
}

export function assertSafeJwksUrl(rawUrl: string, allowLocalhost = false): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new SeaAuthSecurityError('SECURITY_ORIGIN_NOT_TRUSTED', `Invalid JWKS URL: "${rawUrl}".`);
  }

  const host = parsed.hostname.toLowerCase();
  const isLoopback = host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]';

  if (parsed.protocol !== 'https:') {
    if (!(allowLocalhost && parsed.protocol === 'http:' && isLoopback)) {
      throw new SeaAuthSecurityError(
        'SECURITY_ORIGIN_NOT_TRUSTED',
        `JWKS endpoint must use HTTPS: "${parsed.origin}".`
      );
    }
  }

  if (parsed.username !== '' || parsed.password !== '') {
    throw new SeaAuthSecurityError(
      'SECURITY_ORIGIN_NOT_TRUSTED',
      'JWKS URL must not contain embedded credentials.'
    );
  }

  if (isLoopback && !allowLocalhost) {
    throw new SeaAuthSecurityError(
      'SECURITY_ORIGIN_NOT_TRUSTED',
      'JWKS URL cannot target loopback addresses.'
    );
  }

  if (!isLoopback) {
    for (const pattern of PRIVATE_IPV4_PATTERNS) {
      if (pattern.test(host)) {
        throw new SeaAuthSecurityError(
          'SECURITY_ORIGIN_NOT_TRUSTED',
          'JWKS URL cannot target private or link-local metadata networks.'
        );
      }
    }
    if (host.startsWith('fc') || host.startsWith('fd') || host.startsWith('fe80:') || host === '[::]') {
      throw new SeaAuthSecurityError(
        'SECURITY_ORIGIN_NOT_TRUSTED',
        'JWKS URL cannot target private IPv6 networks.'
      );
    }
  }

  return parsed;
}

export async function generateManagedSigningKey(options: {
  readonly alg: JwtSigningAlgorithm;
  readonly rotationIntervalSeconds: number;
  readonly gracePeriodSeconds: number;
  readonly now?: Date;
}): Promise<ManagedSigningKey> {
  const now = options.now ?? new Date();
  const kid = generateId('kid');

  let keyPair: CryptoKeyPair;
  if (options.alg === 'EdDSA') {
    keyPair = (await globalThis.crypto.subtle.generateKey(
      { name: 'Ed25519' } as unknown as AlgorithmIdentifier,
      true,
      ['sign', 'verify']
    )) as CryptoKeyPair;
  } else {
    keyPair = (await globalThis.crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify']
    )) as CryptoKeyPair;
  }

  const exportedPub = (await globalThis.crypto.subtle.exportKey(
    'jwk',
    keyPair.publicKey
  )) as JsonWebKey;
  const exportedPriv = (await globalThis.crypto.subtle.exportKey(
    'jwk',
    keyPair.privateKey
  )) as JsonWebKey;

  if (!exportedPub.x || (options.alg === 'ES256' && !exportedPub.y)) {
    throw new Error('Generated Web Crypto JWK is missing required public coordinate fields.');
  }

  const publicJwk: PublicJsonWebKey =
    options.alg === 'EdDSA'
      ? {
          kty: 'OKP',
          crv: 'Ed25519',
          x: exportedPub.x,
          kid,
          use: 'sig',
          alg: 'EdDSA',
        }
      : {
          kty: 'EC',
          crv: 'P-256',
          x: exportedPub.x,
          ...(exportedPub.y !== undefined ? { y: exportedPub.y } : {}),
          kid,
          use: 'sig',
          alg: 'ES256',
        };

  const privateJwk: JsonWebKey = {
    ...exportedPriv,
    alg: options.alg,
    use: 'sig',
  };

  const rotateAfterAt = new Date(now.getTime() + options.rotationIntervalSeconds * 1000);
  const expiresAt = new Date(
    rotateAfterAt.getTime() + options.gracePeriodSeconds * 1000
  );

  return {
    kid,
    alg: options.alg,
    status: 'active',
    publicJwk,
    privateJwk,
    createdAt: now,
    rotateAfterAt,
    expiresAt,
  };
}

export async function signJwtAccessToken(
  key: ManagedSigningKey,
  claims: JwtAccessTokenClaims
): Promise<string> {
  const headerB64 = encodeJsonBase64Url({
    alg: key.alg,
    typ: 'at+jwt',
    kid: key.kid,
  });
  const payloadB64 = encodeJsonBase64Url(claims);
  const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);

  const importAlg: AlgorithmIdentifier | EcKeyImportParams =
    key.alg === 'EdDSA'
      ? ({ name: 'Ed25519' } as unknown as AlgorithmIdentifier)
      : { name: 'ECDSA', namedCurve: 'P-256' };

  const signAlg: AlgorithmIdentifier | EcdsaParams =
    key.alg === 'EdDSA'
      ? ({ name: 'Ed25519' } as unknown as AlgorithmIdentifier)
      : { name: 'ECDSA', hash: 'SHA-256' };

  const privateKey = await globalThis.crypto.subtle.importKey(
    'jwk',
    key.privateJwk,
    importAlg,
    false,
    ['sign']
  );

  const signatureBuffer = await globalThis.crypto.subtle.sign(
    signAlg,
    privateKey,
    signingInput as BufferSource
  );

  const signatureB64 = bytesToBase64Url(new Uint8Array(signatureBuffer));
  return `${headerB64}.${payloadB64}.${signatureB64}`;
}

async function verifySignatureWithPublicJwk(
  alg: JwtSigningAlgorithm,
  jwk: PublicJsonWebKey,
  signingInput: Uint8Array,
  signature: Uint8Array
): Promise<boolean> {
  if (jwk.alg !== alg) {
    return false;
  }

  let importAlg: AlgorithmIdentifier | EcKeyImportParams;
  let verifyAlg: AlgorithmIdentifier | EcdsaParams;

  if (alg === 'EdDSA') {
    if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519') {
      return false;
    }
    importAlg = { name: 'Ed25519' } as unknown as AlgorithmIdentifier;
    verifyAlg = { name: 'Ed25519' } as unknown as AlgorithmIdentifier;
  } else {
    if (jwk.kty !== 'EC' || jwk.crv !== 'P-256') {
      return false;
    }
    importAlg = { name: 'ECDSA', namedCurve: 'P-256' };
    verifyAlg = { name: 'ECDSA', hash: 'SHA-256' };
  }

  const sanitizedJwk: JsonWebKey = {
    kty: jwk.kty,
    crv: jwk.crv,
    x: jwk.x,
    ...(jwk.y !== undefined ? { y: jwk.y } : {}),
  };

  const publicKey = await globalThis.crypto.subtle.importKey(
    'jwk',
    sanitizedJwk,
    importAlg,
    false,
    ['verify']
  );

  return globalThis.crypto.subtle.verify(
    verifyAlg,
    publicKey,
    signature as BufferSource,
    signingInput as BufferSource
  );
}

export interface VerifyWithPublicKeysParams {
  readonly token: string;
  readonly keys: readonly PublicJsonWebKey[];
  readonly expectedIssuer?: string;
  readonly expectedAudience?: string;
  readonly allowedAlgorithms?: readonly JwtSigningAlgorithm[];
  readonly clockSkewSeconds?: number;
  readonly nowSeconds?: number;
}

/**
 * Cryptographically verifies a compact JWT access token against an explicit trusted public JWKS.
 * Enforces asymmetric allowlist (`EdDSA` / `ES256`), rejects `alg: "none"`, HMAC confusion, and
 * untrusted header key injection (`jwk`, `jku`, `x5u`, `x5c`).
 */
export async function verifyJwtAccessToken(
  params: VerifyWithPublicKeysParams
): Promise<JwtAccessTokenClaims> {
  const parts = typeof params.token === 'string' ? params.token.trim().split('.') : [];
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'Invalid JWT serialization.');
  }

  const [headerB64, payloadB64, signatureB64] = parts;
  const header = decodeJsonSegment(headerB64, 'header');

  // Block JWK / JKU / X5U header injection attacks
  if (
    header['jwk'] !== undefined ||
    header['jku'] !== undefined ||
    header['x5u'] !== undefined ||
    header['x5c'] !== undefined
  ) {
    throw new SeaAuthSecurityError(
      'SECURITY_SUSPICIOUS_ACTIVITY',
      'Embedded key headers (jwk/jku/x5u/x5c) are forbidden in JWT tokens.'
    );
  }

  const alg = header['alg'];
  const allowedAlgs = new Set<string>(
    (params.allowedAlgorithms ?? ['EdDSA', 'ES256']).filter((a) => ALLOWED_JWT_ALGS.has(a))
  );

  if (typeof alg !== 'string' || !allowedAlgs.has(alg)) {
    throw new SeaAuthSecurityError(
      'SECURITY_SUSPICIOUS_ACTIVITY',
      `Disallowed or unsupported JWT algorithm: "${String(alg)}".`
    );
  }

  if (header['typ'] !== undefined && header['typ'] !== 'JWT' && header['typ'] !== 'at+jwt') {
    throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'Unexpected JWT typ header.');
  }

  const claims = decodeJsonSegment(payloadB64, 'payload') as JwtAccessTokenClaims;
  const clockSkew = Math.min(Math.max(params.clockSkewSeconds ?? 15, 0), 60);
  const nowSec = params.nowSeconds ?? Math.floor(Date.now() / 1000);

  if (typeof claims.sub !== 'string' || claims.sub.trim().length === 0) {
    throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'JWT missing valid "sub" claim.');
  }

  if (params.expectedIssuer !== undefined) {
    const norm = (s: string) => (s.endsWith('/') ? s.slice(0, -1) : s);
    if (typeof claims.iss !== 'string' || norm(claims.iss) !== norm(params.expectedIssuer)) {
      throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'JWT issuer mismatch.');
    }
  }

  if (params.expectedAudience !== undefined) {
    const audMatches = Array.isArray(claims.aud)
      ? claims.aud.includes(params.expectedAudience)
      : claims.aud === params.expectedAudience;
    if (!audMatches) {
      throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'JWT audience mismatch.');
    }
  }

  if (typeof claims.exp !== 'number' || !Number.isFinite(claims.exp)) {
    throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'JWT missing numeric "exp" claim.');
  }

  if (claims.exp + clockSkew <= nowSec) {
    throw new SeaAuthAuthenticationError('AUTH_TOKEN_EXPIRED', 'JWT access token has expired.');
  }

  if (claims.nbf !== undefined) {
    if (typeof claims.nbf !== 'number' || claims.nbf - clockSkew > nowSec) {
      throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'JWT access token is not yet valid.');
    }
  }

  const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  const signature = decodeBase64Url(signatureB64);
  const kid = typeof header['kid'] === 'string' ? header['kid'] : undefined;

  const candidates = kid
    ? params.keys.filter((k) => k.kid === kid && k.alg === alg)
    : params.keys.filter((k) => k.alg === alg);

  if (candidates.length === 0) {
    throw new SeaAuthAuthenticationError(
      'AUTH_TOKEN_INVALID',
      'No matching signing key found in JWKS.'
    );
  }

  let verified = false;
  for (const key of candidates) {
    try {
      if (
        await verifySignatureWithPublicJwk(alg as JwtSigningAlgorithm, key, signingInput, signature)
      ) {
        verified = true;
        break;
      }
    } catch {
      // Try next candidate
    }
  }

  if (!verified) {
    throw new SeaAuthAuthenticationError(
      'AUTH_TOKEN_INVALID',
      'JWT cryptographic signature verification failed.'
    );
  }

  return claims;
}

/**
 * Standalone remote JWKS verifier for downstream microservices and Edge workers.
 * Caches public JWKS keys with cooldown-protected key-miss refresh and strict SSRF URL checks.
 */
export function createRemoteJwksVerifier(options: RemoteJwksVerifierOptions): {
  verify(token: string, nowSeconds?: number): Promise<JwtAccessTokenClaims>;
  refreshKeys(): Promise<readonly PublicJsonWebKey[]>;
} {
  const safeUrl = assertSafeJwksUrl(options.jwksUri, options.allowLocalhost === true);
  const fetchFn = options.fetchImpl ?? globalThis.fetch;
  const cacheTtlMs = Math.max(10, options.cacheTtlSeconds ?? 300) * 1000;
  let cachedKeys: readonly PublicJsonWebKey[] = [];
  let cacheExpiresAt = 0;
  let lastForcedRefreshAt = 0;

  async function refreshKeys(): Promise<readonly PublicJsonWebKey[]> {
    const res = await fetchFn(safeUrl.toString(), {
      method: 'GET',
      headers: { accept: 'application/json' },
    });
    if (!res.ok) {
      throw new SeaAuthAuthenticationError(
        'AUTH_TOKEN_INVALID',
        `Failed to fetch remote JWKS (${res.status}).`
      );
    }
    const body = (await res.json()) as { keys?: unknown };
    if (!Array.isArray(body.keys)) {
      throw new SeaAuthAuthenticationError('AUTH_TOKEN_INVALID', 'Remote JWKS document is invalid.');
    }
    cachedKeys = body.keys.filter(
      (k): k is PublicJsonWebKey =>
        Boolean(k) &&
        typeof k === 'object' &&
        typeof (k as PublicJsonWebKey).kid === 'string' &&
        typeof (k as PublicJsonWebKey).x === 'string'
    );
    cacheExpiresAt = Date.now() + cacheTtlMs;
    return cachedKeys;
  }

  async function verify(token: string, nowSeconds?: number): Promise<JwtAccessTokenClaims> {
    const now = Date.now();
    if (cachedKeys.length === 0 || now >= cacheExpiresAt) {
      await refreshKeys();
    }

    try {
      return await verifyJwtAccessToken({
        token,
        keys: cachedKeys,
        expectedIssuer: options.expectedIssuer,
        expectedAudience: options.expectedAudience,
        ...(options.allowedAlgorithms !== undefined
          ? { allowedAlgorithms: options.allowedAlgorithms }
          : {}),
        ...(options.clockSkewSeconds !== undefined
          ? { clockSkewSeconds: options.clockSkewSeconds }
          : {}),
        ...(nowSeconds !== undefined ? { nowSeconds } : {}),
      });
    } catch (err) {
      // Allow a cooldown-protected JWKS refresh on unknown kid during key rotation
      if (
        err instanceof SeaAuthAuthenticationError &&
        err.message.includes('No matching signing key') &&
        now - lastForcedRefreshAt >= 5000
      ) {
        lastForcedRefreshAt = now;
        await refreshKeys();
        return verifyJwtAccessToken({
          token,
          keys: cachedKeys,
          expectedIssuer: options.expectedIssuer,
          expectedAudience: options.expectedAudience,
          ...(options.allowedAlgorithms !== undefined
            ? { allowedAlgorithms: options.allowedAlgorithms }
            : {}),
          ...(options.clockSkewSeconds !== undefined
            ? { clockSkewSeconds: options.clockSkewSeconds }
            : {}),
          ...(nowSeconds !== undefined ? { nowSeconds } : {}),
        });
      }
      throw err;
    }
  }

  return { verify, refreshKeys };
}
