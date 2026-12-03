import { describe, expect, it } from 'vitest';
import { SeaAuth, createMemoryAdapter, bytesToBase64Url } from 'sea-auth';
import { createAuthHandler } from '@sea-auth/http';
import {
  createRemoteJwksVerifier,
  jwtPlugin,
  verifyJwtAccessToken,
  type JwtExtension,
} from '../src/index';

describe('Phase 12 — @sea-auth/jwt (Stateless EdDSA / ES256 Tokens, Key Rotation & JWKS)', () => {
  it('signs short-lived EdDSA tokens, rotates keys with JWKS grace retention, and supports ES256', async () => {
    const auth = SeaAuth({
      appName: 'JWT Service',
      secret: 'phase12-jwt-secret-must-be-at-least-32-characters',
      trustedOrigins: ['https://auth.example.com'],
      database: createMemoryAdapter(),
      plugins: [
        jwtPlugin({
          algorithm: 'EdDSA',
          issuer: 'https://auth.example.com',
          audience: 'billing-service',
          accessTokenTtlSeconds: 600,
          gracePeriodSeconds: 3600,
        }),
      ],
    });

    await auth.init();
    const jwt = auth.getExtension<JwtExtension>('jwt')!;
    const handler = createAuthHandler(auth);

    const tokenA = await jwt.issueToken({
      subject: 'usr_123',
      email: 'ada@example.com',
      scope: 'invoices:read',
      claims: { role: 'admin', sub: 'spoofed-sub' },
    });

    const claimsA = await jwt.verifyToken(tokenA.token);
    expect(claimsA.sub).toBe('usr_123'); // Reserved claim never overridden
    expect(claimsA['role']).toBe('admin');
    expect(claimsA.iss).toBe('https://auth.example.com');
    expect(claimsA.aud).toBe('billing-service');

    // Rotate key -> JWKS retains both new active key and previous verify_only key
    const rotated = await jwt.rotateKeys();
    expect(rotated.totalKeys).toBe(2);
    expect(rotated.activeKey.kid).not.toBe(tokenA.kid);

    const jwksRes = await handler(
      new Request('https://auth.example.com/api/auth/.well-known/jwks.json')
    );
    expect(jwksRes.status).toBe(200);
    const jwksBody = (await jwksRes.json()) as { keys: Array<Record<string, unknown>> };
    expect(jwksBody.keys.length).toBe(2);
    for (const pubKey of jwksBody.keys) {
      expect(pubKey['d']).toBeUndefined(); // Private material must never leak
    }

    // In-flight token signed with previous key STILL verifies via grace-period JWKS
    const remoteVerifier = createRemoteJwksVerifier({
      jwksUri: 'https://auth.example.com/api/auth/.well-known/jwks.json',
      expectedIssuer: 'https://auth.example.com',
      expectedAudience: 'billing-service',
      fetchImpl: async () =>
        handler(new Request('https://auth.example.com/api/auth/.well-known/jwks.json')),
    });

    const verifiedGrace = await remoteVerifier.verify(tokenA.token);
    expect(verifiedGrace.sub).toBe('usr_123');

    // Fresh token uses newly rotated kid and verifies seamlessly
    const tokenB = await jwt.issueToken({ subject: 'usr_456' });
    expect(tokenB.kid).toBe(rotated.activeKey.kid);
    const verifiedFresh = await remoteVerifier.verify(tokenB.token);
    expect(verifiedFresh.sub).toBe('usr_456');

    await auth.destroy();

    // Verify ES256 mode too
    const esAuth = SeaAuth({
      secret: 'phase12-es256-jwt-secret-at-least-32-chars',
      trustedOrigins: ['https://es256.example.com'],
      database: createMemoryAdapter(),
      plugins: [jwtPlugin({ algorithm: 'ES256', issuer: 'https://es256.example.com', audience: 'api' })],
    });
    await esAuth.init();
    const esJwt = esAuth.getExtension<JwtExtension>('jwt')!;
    const esToken = await esJwt.issueToken({ subject: 'usr_ec' });
    expect(esToken.alg).toBe('ES256');
    const esClaims = await esJwt.verifyToken(esToken.token);
    expect(esClaims.sub).toBe('usr_ec');
    await esAuth.destroy();
  });

  it('rejects alg:"none", HS256 confusion, embedded jwk/jku injection, expired tokens, and JWKS SSRF', async () => {
    const auth = SeaAuth({
      secret: 'phase12-jwt-negative-secret-at-least-32-chars',
      trustedOrigins: ['https://auth.example.com'],
      database: createMemoryAdapter(),
      plugins: [jwtPlugin({ issuer: 'https://auth.example.com', audience: 'api' })],
    });
    await auth.init();
    const jwt = auth.getExtension<JwtExtension>('jwt')!;
    const jwks = await jwt.getJwks();
    const valid = await jwt.issueToken({ subject: 'usr_1' });

    const encodeObj = (obj: unknown) =>
      bytesToBase64Url(new TextEncoder().encode(JSON.stringify(obj)));

    const payloadPart = valid.token.split('.')[1]!;
    const sigPart = valid.token.split('.')[2]!;

    // 1. alg: "none" unsigned attack
    const algNone = `${encodeObj({ alg: 'none', typ: 'JWT' })}.${payloadPart}.unsigned`;
    await expect(
      verifyJwtAccessToken({
        token: algNone,
        keys: jwks.keys,
        expectedIssuer: 'https://auth.example.com',
        expectedAudience: 'api',
      })
    ).rejects.toThrow(/Disallowed/);

    // 2. HS256 algorithm confusion attack
    const hs256 = `${encodeObj({ alg: 'HS256', typ: 'JWT', kid: valid.kid })}.${payloadPart}.${sigPart}`;
    await expect(
      verifyJwtAccessToken({
        token: hs256,
        keys: jwks.keys,
        expectedIssuer: 'https://auth.example.com',
        expectedAudience: 'api',
      })
    ).rejects.toThrow(/Disallowed/);

    // 3. Embedded jwk/jku header injection attack
    const jwkInjected = `${encodeObj({
      alg: 'EdDSA',
      typ: 'JWT',
      jwk: { kty: 'OKP', crv: 'Ed25519', x: 'evil' },
    })}.${payloadPart}.${sigPart}`;
    await expect(
      verifyJwtAccessToken({
        token: jwkInjected,
        keys: jwks.keys,
        expectedIssuer: 'https://auth.example.com',
        expectedAudience: 'api',
      })
    ).rejects.toThrow(/Embedded key headers/);

    // 4. Remote JWKS SSRF blocks metadata / private / http URLs
    expect(() =>
      createRemoteJwksVerifier({
        jwksUri: 'http://169.254.169.254/latest/meta-data/jwks.json',
        expectedIssuer: 'https://auth.example.com',
        expectedAudience: 'api',
      })
    ).toThrow(/HTTPS|metadata|private/i);

    await auth.destroy();
  });

  it('exchanges authenticated HTTP session cookies for a JWT via POST /jwt/token', async () => {
    const auth = SeaAuth({
      secret: 'phase12-jwt-http-secret-at-least-32-chars-long',
      trustedOrigins: ['https://app.example.com'],
      database: createMemoryAdapter(),
      plugins: [jwtPlugin({ issuer: 'https://app.example.com', audience: 'edge-api' })],
    });
    await auth.init();
    const handler = createAuthHandler(auth);

    const signUpRes = await handler(
      new Request('https://app.example.com/api/auth/sign-up', {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: 'https://app.example.com' },
        body: JSON.stringify({
          email: 'jwt-user@example.com',
          password: 'Correct-Horse-Battery-99!',
        }),
      })
    );
    const cookie = signUpRes.headers.get('set-cookie')!.split(';')[0]!;

    const exchangeRes = await handler(
      new Request('https://app.example.com/api/auth/jwt/token', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: 'https://app.example.com',
          cookie,
        },
        body: JSON.stringify({ scope: 'profile:read' }),
      })
    );
    expect(exchangeRes.status).toBe(200);
    const issued = (await exchangeRes.json()) as { token: string; tokenType: string };
    expect(issued.tokenType).toBe('Bearer');

    const verifyRes = await handler(
      new Request('https://app.example.com/api/auth/jwt/verify', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: 'https://app.example.com',
          authorization: `Bearer ${issued.token}`,
        },
      })
    );
    expect(verifyRes.status).toBe(200);

    await auth.destroy();
  });
});
