import { describe, expect, it } from 'vitest';
import { bytesToBase64Url, createMemoryAdapter, SeaAuth } from 'sea-auth';
import { createAuthHandler } from '@sea-auth/http';
import { passkeyPlugin, type PasskeyExtension } from '../src/index';

const TEST_SECRET = 'phase5-passkey-test-secret-with-strong-entropy-1234567890';
const FAST_PASSWORD_CONFIG = {
  argon2id: { memoryCost: 12288, timeCost: 2, parallelism: 1 },
} as const;

async function buildAuthenticatorData(rpId: string, flags: number, signCount: number): Promise<Uint8Array> {
  const rpIdHash = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(rpId)));
  const out = new Uint8Array(37);
  out.set(rpIdHash, 0);
  out[32] = flags;
  const view = new DataView(out.buffer);
  view.setUint32(33, signCount, false);
  return out;
}

async function signAssertion(
  privateKey: CryptoKey,
  alg: -7 | -257,
  authenticatorData: Uint8Array,
  clientDataBytes: Uint8Array
): Promise<string> {
  const clientDataHash = new Uint8Array(await crypto.subtle.digest('SHA-256', clientDataBytes as BufferSource));
  const payload = new Uint8Array(authenticatorData.length + clientDataHash.length);
  payload.set(authenticatorData, 0);
  payload.set(clientDataHash, authenticatorData.length);

  const sigBuf = await crypto.subtle.sign(
    alg === -7 ? { name: 'ECDSA', hash: 'SHA-256' } : { name: 'RSASSA-PKCS1-v1_5' },
    privateKey,
    payload
  );
  return bytesToBase64Url(new Uint8Array(sigBuf));
}

describe('Phase 5 — @sea-auth/passkey (WebAuthn / FIDO2 & Device Management)', () => {
  it('verifies real Web Crypto ES256 & RS256 passkeys, issues Core sessions, detects cloned authenticators, and enforces ownership', async () => {
    const auth = SeaAuth({
      secret: TEST_SECRET,
      database: createMemoryAdapter(),
      trustedOrigins: ['https://app.example.com'],
      password: FAST_PASSWORD_CONFIG,
      plugins: [
        passkeyPlugin({
          rpId: 'app.example.com',
          rpName: 'Sea Auth Demo',
          userVerification: 'required',
        }),
      ],
    });
    await auth.init();

    const handler = createAuthHandler(auth);
    const passkey = auth.getExtension<PasskeyExtension>('passkey')!;

    const alice = await auth.signUp({ email: 'alice@example.com', password: 'StrongPassword!123', name: 'Alice' });
    const bob = await auth.signUp({ email: 'bob@example.com', password: 'StrongPassword!123', name: 'Bob' });
    const aliceCookie = alice.setCookie!.split(';')[0]!;

    // 1. Generate real ECDSA P-256 (ES256) keypair representing Alice's Touch ID authenticator
    const ecKeyPair = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify']
    );
    const ecSpki = bytesToBase64Url(new Uint8Array(await crypto.subtle.exportKey('spki', ecKeyPair.publicKey)));

    // Registration options over HTTP
    const regOptRes = await handler(
      new Request('https://app.example.com/api/auth/passkey/register/options', {
        method: 'POST',
        headers: { cookie: aliceCookie },
      })
    );
    expect(regOptRes.status).toBe(200);
    const regOpt = (await regOptRes.json()) as {
      challengeId: string;
      options: { challenge: string };
    };

    const regClientData = new TextEncoder().encode(
      JSON.stringify({
        type: 'webauthn.create',
        challenge: regOpt.options.challenge,
        origin: 'https://app.example.com',
      })
    );
    // Flags: UP (0x01) | UV (0x04) | BE (0x08) | BS (0x10) = 0x1d
    const regAuthData = await buildAuthenticatorData('app.example.com', 0x1d, 1);

    const regVerifyRes = await handler(
      new Request('https://app.example.com/api/auth/passkey/register/verify', {
        method: 'POST',
        headers: { 'content-type': 'application/json', cookie: aliceCookie },
        body: JSON.stringify({
          challengeId: regOpt.challengeId,
          credentialId: 'cred-alice-macbook',
          publicKeySpki: ecSpki,
          algorithm: -7,
          clientDataJSON: bytesToBase64Url(regClientData),
          authenticatorData: bytesToBase64Url(regAuthData),
          deviceName: 'MacBook Pro Touch ID',
        }),
      })
    );
    expect(regVerifyRes.status).toBe(201);

    // 2. Authenticate with real ES256 cryptographic signature over HTTP (signCount = 2 > 1)
    const authOptRes = await handler(
      new Request('https://app.example.com/api/auth/passkey/authenticate/options', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ userId: alice.user.id }),
      })
    );
    const authOpt = (await authOptRes.json()) as { challengeId: string; options: { challenge: string } };

    const assertClientData = new TextEncoder().encode(
      JSON.stringify({
        type: 'webauthn.get',
        challenge: authOpt.options.challenge,
        origin: 'https://app.example.com',
      })
    );
    const assertAuthData = await buildAuthenticatorData('app.example.com', 0x1d, 2);
    const es256Sig = await signAssertion(ecKeyPair.privateKey, -7, assertAuthData, assertClientData);

    const authVerifyRes = await handler(
      new Request('https://app.example.com/api/auth/passkey/authenticate/verify', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          challengeId: authOpt.challengeId,
          credentialId: 'cred-alice-macbook',
          clientDataJSON: bytesToBase64Url(assertClientData),
          authenticatorData: bytesToBase64Url(assertAuthData),
          signature: es256Sig,
        }),
      })
    );
    expect(authVerifyRes.status).toBe(200);
    const newCookie = authVerifyRes.headers.get('set-cookie')!;
    const validated = await auth.getSession({ headers: new Headers({ cookie: newCookie.split(';')[0]! }) });
    expect(validated?.user.id).toBe(alice.user.id);

    // 3. Negative security tests:
    // 3a. Replayed challenge -> rejected
    await expect(
      passkey.verifyAuthentication({
        challengeId: authOpt.challengeId,
        credentialId: 'cred-alice-macbook',
        clientDataJSON: bytesToBase64Url(assertClientData),
        authenticatorData: bytesToBase64Url(assertAuthData),
        signature: es256Sig,
      })
    ).rejects.toMatchObject({ code: 'SECURITY_CSRF_FAILED' });

    // 3b. Cloned authenticator (signCount = 2 <= stored 2) -> SECURITY_SUSPICIOUS_ACTIVITY!
    const cloneOpt = await passkey.generateAuthenticationOptions({ userId: alice.user.id });
    const cloneClientData = new TextEncoder().encode(
      JSON.stringify({ type: 'webauthn.get', challenge: cloneOpt.options.challenge, origin: 'https://app.example.com' })
    );
    const cloneAuthData = await buildAuthenticatorData('app.example.com', 0x1d, 2); // did not advance!
    const cloneSig = await signAssertion(ecKeyPair.privateKey, -7, cloneAuthData, cloneClientData);
    await expect(
      passkey.verifyAuthentication({
        challengeId: cloneOpt.challengeId,
        credentialId: 'cred-alice-macbook',
        clientDataJSON: bytesToBase64Url(cloneClientData),
        authenticatorData: bytesToBase64Url(cloneAuthData),
        signature: cloneSig,
      })
    ).rejects.toMatchObject({ code: 'SECURITY_SUSPICIOUS_ACTIVITY' });

    // 3c. Tampered signature -> rejected
    const badSigOpt = await passkey.generateAuthenticationOptions({ userId: alice.user.id });
    const badSigClientData = new TextEncoder().encode(
      JSON.stringify({ type: 'webauthn.get', challenge: badSigOpt.options.challenge, origin: 'https://app.example.com' })
    );
    const badSigAuthData = await buildAuthenticatorData('app.example.com', 0x1d, 3);
    await expect(
      passkey.verifyAuthentication({
        challengeId: badSigOpt.challengeId,
        credentialId: 'cred-alice-macbook',
        clientDataJSON: bytesToBase64Url(badSigClientData),
        authenticatorData: bytesToBase64Url(badSigAuthData),
        signature: bytesToBase64Url(new Uint8Array(64).fill(7)),
      })
    ).rejects.toMatchObject({ code: 'AUTH_INVALID_CREDENTIALS' });

    // 3d. Wrong origin -> rejected
    const badOriginOpt = await passkey.generateAuthenticationOptions({ userId: alice.user.id });
    const badOriginClientData = new TextEncoder().encode(
      JSON.stringify({ type: 'webauthn.get', challenge: badOriginOpt.options.challenge, origin: 'https://evil.example.com' })
    );
    await expect(
      passkey.verifyAuthentication({
        challengeId: badOriginOpt.challengeId,
        credentialId: 'cred-alice-macbook',
        clientDataJSON: bytesToBase64Url(badOriginClientData),
        authenticatorData: bytesToBase64Url(badSigAuthData),
        signature: es256Sig,
      })
    ).rejects.toMatchObject({ code: 'SECURITY_ORIGIN_NOT_TRUSTED' });

    // 4. RS256 (-257) hardware security key verification
    const rsaKeyPair = await crypto.subtle.generateKey(
      {
        name: 'RSASSA-PKCS1-v1_5',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256',
      },
      true,
      ['sign', 'verify']
    );
    const rsaSpki = bytesToBase64Url(new Uint8Array(await crypto.subtle.exportKey('spki', rsaKeyPair.publicKey)));
    const rsaRegOpt = await passkey.generateRegistrationOptions({ userId: alice.user.id });
    await passkey.verifyRegistration({
      userId: alice.user.id,
      challengeId: rsaRegOpt.challengeId,
      credentialId: 'cred-alice-yubikey',
      publicKeySpki: rsaSpki,
      algorithm: -257,
      clientDataJSON: bytesToBase64Url(
        new TextEncoder().encode(
          JSON.stringify({ type: 'webauthn.create', challenge: rsaRegOpt.options.challenge, origin: 'https://app.example.com' })
        )
      ),
      authenticatorData: bytesToBase64Url(await buildAuthenticatorData('app.example.com', 0x05, 0)),
      deviceName: 'YubiKey 5C',
    });

    const rsaAuthOpt = await passkey.generateAuthenticationOptions({ userId: alice.user.id });
    const rsaClientData = new TextEncoder().encode(
      JSON.stringify({ type: 'webauthn.get', challenge: rsaAuthOpt.options.challenge, origin: 'https://app.example.com' })
    );
    const rsaAuthData = await buildAuthenticatorData('app.example.com', 0x05, 0);
    const rsaSig = await signAssertion(rsaKeyPair.privateKey, -257, rsaAuthData, rsaClientData);
    const rsaResult = await passkey.verifyAuthentication({
      challengeId: rsaAuthOpt.challengeId,
      credentialId: 'cred-alice-yubikey',
      clientDataJSON: bytesToBase64Url(rsaClientData),
      authenticatorData: bytesToBase64Url(rsaAuthData),
      signature: rsaSig,
    });
    expect(rsaResult.user.id).toBe(alice.user.id);

    // 5. Device management & strict cross-user ownership isolation
    expect(await passkey.listPasskeys(alice.user.id)).toHaveLength(2);
    // Bob cannot rename or delete Alice's passkey!
    expect(await passkey.renamePasskey(bob.user.id, 'cred-alice-macbook', 'Hijacked')).toBeNull();
    expect(await passkey.deletePasskey(bob.user.id, 'cred-alice-macbook')).toBe(false);
    // Alice can rename and delete her own passkeys
    const renamed = await passkey.renamePasskey(alice.user.id, 'cred-alice-macbook', 'Work MacBook');
    expect(renamed?.deviceName).toBe('Work MacBook');
    expect(await passkey.deletePasskey(alice.user.id, 'cred-alice-macbook')).toBe(true);
    expect(await passkey.listPasskeys(alice.user.id)).toHaveLength(1);

    await auth.destroy();
  });
});
