import { describe, expect, it } from 'vitest';
import {
  bytesToBase64Url,
  createMemoryAdapter,
  SeaAuth,
  SeaAuthError,
} from 'sea-auth';
import { createAuthHandler } from '@sea-auth/http';
import {
  assertSafeProviderUrl,
  computePkceChallengeS256,
  createMemoryOAuthStateStore,
  generatePkcePair,
  oauthPlugin,
  verifyOidcIdToken,
  verifyPkceS256,
  type OAuthExtension,
} from '../src/index';
import { googlePlugin } from '@sea-auth/google';
import { githubPlugin } from '@sea-auth/github';
import { microsoftPlugin } from '@sea-auth/microsoft';
import { facebookPlugin } from '@sea-auth/facebook';

const TEST_SECRET = 'phase5-oauth-test-secret-with-plenty-of-entropy-1234567890';
const FAST_PASSWORD_CONFIG = {
  argon2id: { memoryCost: 12288, timeCost: 2, parallelism: 1 },
} as const;

async function signJwt(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  privateKey: CryptoKey,
  algorithm: 'RS256' | 'ES256'
): Promise<string> {
  const enc = new TextEncoder();
  const h = bytesToBase64Url(enc.encode(JSON.stringify(header)));
  const p = bytesToBase64Url(enc.encode(JSON.stringify(payload)));
  const signingInput = enc.encode(`${h}.${p}`);

  const sigBuf = await crypto.subtle.sign(
    algorithm === 'RS256'
      ? { name: 'RSASSA-PKCS1-v1_5' }
      : { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    signingInput
  );

  return `${h}.${p}.${bytesToBase64Url(new Uint8Array(sigBuf))}`;
}

describe('Phase 5 — @sea-auth/oauth + Official Provider Plugins', () => {
  it('generates and verifies PKCE S256 pairs and blocks SSRF provider URLs', async () => {
    const pair = await generatePkcePair();
    expect(pair.codeChallengeMethod).toBe('S256');
    expect(pair.codeVerifier.length).toBeGreaterThanOrEqual(43);
    expect(await computePkceChallengeS256(pair.codeVerifier)).toBe(pair.codeChallenge);
    expect(await verifyPkceS256(pair.codeVerifier, pair.codeChallenge)).toBe(true);
    expect(await verifyPkceS256(`${pair.codeVerifier}x`, pair.codeChallenge)).toBe(false);

    // SSRF protections
    expect(() => assertSafeProviderUrl('https://accounts.google.com/o/oauth2/v2/auth')).not.toThrow();
    expect(() => assertSafeProviderUrl('http://169.254.169.254/latest/meta-data/')).toThrow(SeaAuthError);
    expect(() => assertSafeProviderUrl('http://127.0.0.1:8080/token')).toThrow(SeaAuthError);
    expect(() => assertSafeProviderUrl('http://example.com/token')).toThrow(SeaAuthError);
    expect(() => assertSafeProviderUrl('https://10.0.0.5/token')).toThrow(SeaAuthError);
  });

  it('verifies real RS256 and ES256 OIDC ID tokens and rejects alg:none, tampered sig, wrong nonce, and expired tokens', async () => {
    const rsaPair = await crypto.subtle.generateKey(
      {
        name: 'RSASSA-PKCS1-v1_5',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256',
      },
      true,
      ['sign', 'verify']
    );
    const rsaPubJwk = { ...(await crypto.subtle.exportKey('jwk', rsaPair.publicKey)), kid: 'rsa-1', alg: 'RS256' };

    const ecPair = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify']
    );
    const ecPubJwk = { ...(await crypto.subtle.exportKey('jwk', ecPair.publicKey)), kid: 'ec-1', alg: 'ES256' };

    const nowSec = Math.floor(Date.now() / 1000);
    const baseClaims = {
      iss: 'https://accounts.google.com',
      aud: 'google-client-id',
      sub: 'sub-user-101',
      email: 'alice@example.com',
      email_verified: true,
      nonce: 'nonce-xyz-123',
      iat: nowSec - 10,
      exp: nowSec + 300,
    };

    const rsJwt = await signJwt({ alg: 'RS256', typ: 'JWT', kid: 'rsa-1' }, baseClaims, rsaPair.privateKey, 'RS256');
    const verifiedRs = await verifyOidcIdToken({
      idToken: rsJwt,
      expectedIssuer: 'https://accounts.google.com',
      expectedAudience: 'google-client-id',
      expectedNonce: 'nonce-xyz-123',
      staticKeys: [rsaPubJwk],
    });
    expect(verifiedRs.sub).toBe('sub-user-101');
    expect(verifiedRs.email).toBe('alice@example.com');

    const esJwt = await signJwt({ alg: 'ES256', typ: 'JWT', kid: 'ec-1' }, baseClaims, ecPair.privateKey, 'ES256');
    const verifiedEs = await verifyOidcIdToken({
      idToken: esJwt,
      expectedIssuer: 'https://accounts.google.com',
      expectedAudience: 'google-client-id',
      expectedNonce: 'nonce-xyz-123',
      staticKeys: [ecPubJwk],
    });
    expect(verifiedEs.sub).toBe('sub-user-101');

    // Reject alg: "none"
    const enc = new TextEncoder();
    const noneJwt = `${bytesToBase64Url(enc.encode(JSON.stringify({ alg: 'none' })))}.${bytesToBase64Url(enc.encode(JSON.stringify(baseClaims)))}.`;
    await expect(
      verifyOidcIdToken({
        idToken: noneJwt,
        expectedIssuer: 'https://accounts.google.com',
        expectedAudience: 'google-client-id',
        expectedNonce: 'nonce-xyz-123',
        staticKeys: [rsaPubJwk],
      })
    ).rejects.toMatchObject({ code: 'AUTH_TOKEN_INVALID' });

    // Reject tampered payload
    const parts = rsJwt.split('.');
    const tamperedPayload = bytesToBase64Url(enc.encode(JSON.stringify({ ...baseClaims, sub: 'attacker' })));
    await expect(
      verifyOidcIdToken({
        idToken: `${parts[0]}.${tamperedPayload}.${parts[2]}`,
        expectedIssuer: 'https://accounts.google.com',
        expectedAudience: 'google-client-id',
        expectedNonce: 'nonce-xyz-123',
        staticKeys: [rsaPubJwk],
      })
    ).rejects.toMatchObject({ code: 'AUTH_TOKEN_INVALID' });

    // Reject wrong nonce
    await expect(
      verifyOidcIdToken({
        idToken: rsJwt,
        expectedIssuer: 'https://accounts.google.com',
        expectedAudience: 'google-client-id',
        expectedNonce: 'wrong-nonce',
        staticKeys: [rsaPubJwk],
      })
    ).rejects.toMatchObject({ code: 'SECURITY_CSRF_FAILED' });

    // Reject expired token
    const expiredJwt = await signJwt(
      { alg: 'RS256', typ: 'JWT', kid: 'rsa-1' },
      { ...baseClaims, exp: nowSec - 600 },
      rsaPair.privateKey,
      'RS256'
    );
    await expect(
      verifyOidcIdToken({
        idToken: expiredJwt,
        expectedIssuer: 'https://accounts.google.com',
        expectedAudience: 'google-client-id',
        expectedNonce: 'nonce-xyz-123',
        staticKeys: [rsaPubJwk],
      })
    ).rejects.toMatchObject({ code: 'AUTH_TOKEN_EXPIRED' });
  });

  it('runs end-to-end Google OIDC flow via HTTP routes, issues Core session, and blocks state replay & provider mix-up', async () => {
    const rsaPair = await crypto.subtle.generateKey(
      {
        name: 'RSASSA-PKCS1-v1_5',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256',
      },
      true,
      ['sign', 'verify']
    );
    const rsaPubJwk = { ...(await crypto.subtle.exportKey('jwk', rsaPair.publicKey)), kid: 'google-k1', alg: 'RS256' };

    let capturedNonce = '';
    let capturedCodeChallenge = '';

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === 'https://oauth2.googleapis.com/token') {
        const body = new URLSearchParams(String(init?.body ?? ''));
        // Verify PKCE code_verifier matches S256 challenge sent in authorize step
        expect(await verifyPkceS256(body.get('code_verifier') ?? '', capturedCodeChallenge)).toBe(true);
        const nowSec = Math.floor(Date.now() / 1000);
        const idToken = await signJwt(
          { alg: 'RS256', kid: 'google-k1', typ: 'JWT' },
          {
            iss: 'https://accounts.google.com',
            aud: 'g-client',
            sub: 'google-sub-42',
            email: 'nina@example.com',
            email_verified: true,
            name: 'Nina Developer',
            nonce: capturedNonce,
            iat: nowSec,
            exp: nowSec + 300,
          },
          rsaPair.privateKey,
          'RS256'
        );
        return new Response(
          JSON.stringify({ access_token: 'g-access-token', id_token: idToken, expires_in: 3600, scope: 'openid email profile' }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }
      if (url === 'https://openidconnect.googleapis.com/v1/userinfo') {
        return new Response(
          JSON.stringify({ sub: 'google-sub-42', email: 'nina@example.com', email_verified: true, name: 'Nina Developer' }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }
      throw new Error(`Unexpected fetch URL: ${url}`);
    };

    const auth = SeaAuth({
      secret: TEST_SECRET,
      database: createMemoryAdapter(),
      trustedOrigins: ['https://app.example.com'],
      password: FAST_PASSWORD_CONFIG,
      plugins: [
        oauthPlugin({
          fetch: mockFetch,
          staticJwks: { google: [rsaPubJwk] },
          stateStore: createMemoryOAuthStateStore(),
        }),
        googlePlugin({
          clientId: 'g-client',
          clientSecret: 'g-secret',
          redirectUri: 'https://app.example.com/api/auth/oauth/google/callback',
        }),
        githubPlugin({
          clientId: 'gh-client',
          clientSecret: 'gh-secret',
          redirectUri: 'https://app.example.com/api/auth/oauth/github/callback',
        }),
      ],
    });
    await auth.init();

    const handler = createAuthHandler(auth);

    // 1. Authorize redirect via HTTP
    const startRes = await handler(
      new Request('https://app.example.com/api/auth/oauth/google/authorize?redirectTo=https://app.example.com/dashboard')
    );
    expect(startRes.status).toBe(302);
    const redirectLoc = new URL(startRes.headers.get('location')!);
    expect(redirectLoc.origin).toBe('https://accounts.google.com');
    expect(redirectLoc.searchParams.get('code_challenge_method')).toBe('S256');
    capturedNonce = redirectLoc.searchParams.get('nonce')!;
    capturedCodeChallenge = redirectLoc.searchParams.get('code_challenge')!;
    const state = redirectLoc.searchParams.get('state')!;

    // 2. Provider mix-up attack: submit Google's state to GitHub callback -> must fail!
    const oauth = auth.getExtension<OAuthExtension>('oauth')!;
    await expect(
      oauth.handleCallback({ providerId: 'github', code: 'evil-code', state })
    ).rejects.toMatchObject({ code: 'SECURITY_CSRF_FAILED' });

    // 3. Re-issue clean state and complete Google callback over HTTP
    const startRes2 = await handler(
      new Request('https://app.example.com/api/auth/oauth/google/authorize?redirectTo=https://app.example.com/dashboard')
    );
    const redirectLoc2 = new URL(startRes2.headers.get('location')!);
    capturedNonce = redirectLoc2.searchParams.get('nonce')!;
    capturedCodeChallenge = redirectLoc2.searchParams.get('code_challenge')!;
    const state2 = redirectLoc2.searchParams.get('state')!;

    const cbRes = await handler(
      new Request(`https://app.example.com/api/auth/oauth/google/callback?code=valid-auth-code&state=${encodeURIComponent(state2)}`)
    );
    expect(cbRes.status).toBe(302);
    expect(cbRes.headers.get('location')).toBe('https://app.example.com/dashboard');
    const setCookie = cbRes.headers.get('set-cookie')!;
    expect(setCookie).toContain('HttpOnly');

    // Verify real Core session from issued cookie
    const cookieHeader = setCookie.split(';')[0]!;
    const session = await auth.getSession({ headers: new Headers({ cookie: cookieHeader }) });
    expect(session?.user.email).toBe('nina@example.com');
    expect(session?.user.emailVerified).toBe(true);

    // 4. State replay attack -> must fail!
    await expect(
      oauth.handleCallback({ providerId: 'google', code: 'valid-auth-code', state: state2 })
    ).rejects.toMatchObject({ code: 'SECURITY_CSRF_FAILED' });

    // 5. Account lockout protection: cannot unlink sole OAuth method without password
    const linked = await oauth.listAccounts(session!.user.id);
    expect(linked).toHaveLength(1);
    await expect(
      oauth.unlinkAccount(session!.user.id, 'google', 'google-sub-42')
    ).rejects.toMatchObject({ code: 'VALIDATION_FAILED' });

    await auth.destroy();
  });

  it('supports GitHub (/user/emails fallback), Microsoft (tenant OIDC), Facebook (appsecret_proof), and blocks unverified email takeover', async () => {
    const ecPair = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify']
    );
    const ecPubJwk = { ...(await crypto.subtle.exportKey('jwk', ecPair.publicKey)), kid: 'ms-k1', alg: 'ES256' };

    let msNonce = '';
    let facebookProofSeen = '';

    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;

      // GitHub token + private email fallback
      if (url === 'https://github.com/login/oauth/access_token') {
        return new Response(JSON.stringify({ access_token: 'gh-tok', scope: 'read:user user:email' }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url === 'https://api.github.com/user') {
        return new Response(JSON.stringify({ id: 777, login: 'octocat', name: 'Octo Cat', email: null }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url === 'https://api.github.com/user/emails') {
        return new Response(
          JSON.stringify([
            { email: 'unverified@example.com', primary: false, verified: false },
            { email: 'octo@example.com', primary: true, verified: true },
          ]),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }

      // Microsoft tenant token + OIDC ID token
      if (url === 'https://login.microsoftonline.com/my-tenant/oauth2/v2.0/token') {
        const nowSec = Math.floor(Date.now() / 1000);
        const idToken = await signJwt(
          { alg: 'ES256', kid: 'ms-k1', typ: 'JWT' },
          {
            iss: 'https://login.microsoftonline.com/my-tenant/v2.0',
            aud: 'ms-client',
            sub: 'ms-sub-99',
            email: 'corp@example.com',
            email_verified: true,
            nonce: msNonce,
            iat: nowSec,
            exp: nowSec + 300,
          },
          ecPair.privateKey,
          'ES256'
        );
        return new Response(JSON.stringify({ access_token: 'ms-tok', id_token: idToken }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url === 'https://graph.microsoft.com/oidc/userinfo') {
        return new Response(JSON.stringify({ sub: 'ms-sub-99', email: 'corp@example.com', name: 'Corp User' }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }

      // Facebook token + Graph API appsecret_proof check + unverified email scenario
      if (url.startsWith('https://graph.facebook.com/v20.0/oauth/access_token')) {
        return new Response(JSON.stringify({ access_token: 'fb-tok' }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url.startsWith('https://graph.facebook.com/v20.0/me')) {
        const parsed = new URL(url);
        facebookProofSeen = parsed.searchParams.get('appsecret_proof') ?? '';
        return new Response(
          JSON.stringify({ id: 'fb-user-55', email: 'victim@example.com', name: 'FB User' }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }

      throw new Error(`Unexpected fetch URL: ${url}`);
    };

    const auth = SeaAuth({
      secret: TEST_SECRET,
      database: createMemoryAdapter(),
      trustedOrigins: ['https://app.example.com'],
      password: FAST_PASSWORD_CONFIG,
      plugins: [
        oauthPlugin({
          fetch: mockFetch,
          allowVerifiedEmailAutoLink: true,
          staticJwks: { microsoft: [ecPubJwk] },
        }),
        githubPlugin({
          clientId: 'gh-client',
          clientSecret: 'gh-secret',
          redirectUri: 'https://app.example.com/api/auth/oauth/github/callback',
        }),
        microsoftPlugin({
          clientId: 'ms-client',
          clientSecret: 'ms-secret',
          redirectUri: 'https://app.example.com/api/auth/oauth/microsoft/callback',
          tenant: 'my-tenant',
        }),
        facebookPlugin({
          clientId: 'fb-client',
          clientSecret: 'fb-secret',
          redirectUri: 'https://app.example.com/api/auth/oauth/facebook/callback',
        }),
      ],
    });
    await auth.init();

    const oauth = auth.getExtension<OAuthExtension>('oauth')!;
    expect([...oauth.listProviders()].sort()).toEqual(['facebook', 'github', 'microsoft']);

    // 1. GitHub resolves primary verified email from /user/emails
    const ghStart = await oauth.createAuthorizationUrl({ providerId: 'github' });
    const ghRes = await oauth.handleCallback({ providerId: 'github', code: 'gh-code', state: ghStart.state });
    expect(ghRes.user.email).toBe('octo@example.com');
    expect(ghRes.user.emailVerified).toBe(true);

    // 2. Microsoft Entra ID OIDC verification
    const msStart = await oauth.createAuthorizationUrl({ providerId: 'microsoft' });
    msNonce = new URL(msStart.url).searchParams.get('nonce')!;
    const msRes = await oauth.handleCallback({ providerId: 'microsoft', code: 'ms-code', state: msStart.state });
    expect(msRes.user.email).toBe('corp@example.com');

    // 3. Account takeover defense: victim already exists with password -> Facebook (emailVerified: false) MUST NOT auto-link!
    const existingVictim = await auth.signUp({
      email: 'victim@example.com',
      password: 'StrongPassword!123',
      name: 'Victim User',
    });

    const fbStart = await oauth.createAuthorizationUrl({ providerId: 'facebook' });
    await expect(
      oauth.handleCallback({ providerId: 'facebook', code: 'fb-code', state: fbStart.state })
    ).rejects.toMatchObject({ code: 'AUTH_EMAIL_ALREADY_EXISTS' });

    // Confirm Facebook Graph API received a real 64-hex HMAC-SHA256 appsecret_proof
    expect(facebookProofSeen).toMatch(/^[a-f0-9]{64}$/);

    // 4. Explicit authenticated linking succeeds and can be cleanly unlinked because user has a password!
    const fbLinkStart = await oauth.createAuthorizationUrl({
      providerId: 'facebook',
      linkUserId: existingVictim.user.id,
    });
    const fbLinked = await oauth.handleCallback({ providerId: 'facebook', code: 'fb-code', state: fbLinkStart.state });
    expect(fbLinked.user.id).toBe(existingVictim.user.id);
    expect(await oauth.unlinkAccount(existingVictim.user.id, 'facebook', 'fb-user-55')).toBe(true);

    await auth.destroy();
  });
});
