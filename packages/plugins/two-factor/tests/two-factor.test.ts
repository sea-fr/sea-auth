import { describe, expect, it } from 'vitest';
import { createMemoryAdapter, SeaAuth } from 'sea-auth';
import { createAuthHandler } from '@sea-auth/http';
import {
  createMemoryTwoFactorStore,
  decryptTotpSecret,
  encodeBase32,
  encryptTotpSecret,
  generateTotp,
  twoFactorPlugin,
  type TwoFactorExtension,
} from '../src/index';

const TEST_SECRET = 'phase5-2fa-master-secret-with-strong-entropy-1234567890';
const FAST_PASSWORD_CONFIG = {
  argon2id: { memoryCost: 12288, timeCost: 2, parallelism: 1 },
} as const;

describe('Phase 5 — @sea-auth/two-factor (RFC 6238 TOTP & Backup Codes)', () => {
  it('matches official RFC 6238 SHA-1 test vectors and encrypts secrets at rest with AES-256-GCM', async () => {
    // Official RFC 6238 Appendix B seed: ASCII "12345678901234567890"
    const seedBytes = new TextEncoder().encode('12345678901234567890');
    const base32Seed = encodeBase32(seedBytes);
    expect(base32Seed).toBe('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');

    // RFC 6238 T=59s -> 94287082 (8 digits) / 287082 (6 digits)
    expect((await generateTotp(base32Seed, { digits: 8, period: 30, algorithm: 'SHA-1', timestampMs: 59_000 })).code).toBe(
      '94287082'
    );
    expect((await generateTotp(base32Seed, { digits: 6, period: 30, algorithm: 'SHA-1', timestampMs: 59_000 })).code).toBe(
      '287082'
    );
    // RFC 6238 T=1111111109s -> 07081804 (8 digits)
    expect(
      (await generateTotp(base32Seed, { digits: 8, period: 30, algorithm: 'SHA-1', timestampMs: 1111111109_000 })).code
    ).toBe('07081804');

    // AES-256-GCM at-rest encryption proof
    const ciphertext = await encryptTotpSecret(base32Seed, TEST_SECRET);
    expect(ciphertext.startsWith('v1:')).toBe(true);
    expect(ciphertext).not.toContain(base32Seed);
    expect(await decryptTotpSecret(ciphertext, TEST_SECRET)).toBe(base32Seed);

    // Wrong master secret fails authenticated decryption
    await expect(decryptTotpSecret(ciphertext, 'wrong-master-secret')).rejects.toThrow();
  });

  it('runs setup -> confirmSetup -> TOTP replay protection -> backup code consumption -> two-step challenge -> HTTP routes', async () => {
    const store = createMemoryTwoFactorStore();
    const auth = SeaAuth({
      appName: 'SeaAuthApp',
      secret: TEST_SECRET,
      database: createMemoryAdapter(),
      trustedOrigins: ['https://app.example.com'],
      password: FAST_PASSWORD_CONFIG,
      plugins: [
        twoFactorPlugin({
          store,
          issuer: 'SeaAuthApp',
          backupCodeCount: 8,
          maxFailedAttempts: 3,
        }),
      ],
    });
    await auth.init();

    const handler = createAuthHandler(auth);
    const twoFactor = auth.getExtension<TwoFactorExtension>('two-factor')!;

    const signedUp = await auth.signUp({
      email: 'sari@example.com',
      password: 'VeryStrongPassword!99',
      name: 'Sari',
    });
    const cookieHeader = signedUp.setCookie!.split(';')[0]!;

    // 1. Setup via authenticated HTTP route
    const setupRes = await handler(
      new Request('https://app.example.com/api/auth/two-factor/setup', {
        method: 'POST',
        headers: { cookie: cookieHeader },
      })
    );
    expect(setupRes.status).toBe(200);
    const setupBody = (await setupRes.json()) as { secret: string; uri: string };
    expect(setupBody.uri).toContain('otpauth://totp/');
    expect(setupBody.uri).toContain('issuer=SeaAuthApp');

    // Stored record MUST encrypt secret at rest (never store plaintext Base32)
    const rawStored = await store.get(signedUp.user.id);
    expect(rawStored?.encryptedSecret).toBeDefined();
    expect(rawStored?.encryptedSecret).not.toContain(setupBody.secret);
    expect(rawStored?.enabled).toBe(false);

    // 2. Confirm enrollment with live TOTP code via HTTP
    const { code: currentCode } = await generateTotp(setupBody.secret);
    const confirmRes = await handler(
      new Request('https://app.example.com/api/auth/two-factor/verify-setup', {
        method: 'POST',
        headers: { 'content-type': 'application/json', cookie: cookieHeader },
        body: JSON.stringify({ code: currentCode }),
      })
    );
    expect(confirmRes.status).toBe(200);
    const confirmBody = (await confirmRes.json()) as { enabled: boolean; backupCodes: string[] };
    expect(confirmBody.enabled).toBe(true);
    expect(confirmBody.backupCodes).toHaveLength(8);

    // 3. Replaying the EXACT same TOTP code in the same 30s time step MUST fail with AUTH_TOKEN_REPLAYED!
    await expect(twoFactor.verifyCode(signedUp.user.id, currentCode)).rejects.toMatchObject({
      code: 'AUTH_TOKEN_REPLAYED',
    });

    // 4. Two-step challenge using a single-use backup code via HTTP
    const challenge = await twoFactor.createChallenge(signedUp.user.id);
    const firstBackupCode = confirmBody.backupCodes[0]!;
    const chRes = await handler(
      new Request('https://app.example.com/api/auth/two-factor/verify', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ challengeToken: challenge.challengeToken, code: firstBackupCode }),
      })
    );
    expect(chRes.status).toBe(200);
    const chBody = (await chRes.json()) as { verified: boolean; method: string; remainingBackupCodes: number };
    expect(chBody.verified).toBe(true);
    expect(chBody.method).toBe('backup_code');
    expect(chBody.remainingBackupCodes).toBe(7);
    expect(chRes.headers.get('set-cookie')).toContain('HttpOnly');

    // 5. Replaying the consumed backup code fails
    await expect(twoFactor.verifyCode(signedUp.user.id, firstBackupCode)).rejects.toMatchObject({
      code: 'AUTH_TOKEN_INVALID',
    });

    // 6. Regenerate backup codes using a fresh remaining backup code
    const regen = await twoFactor.regenerateBackupCodes(signedUp.user.id, confirmBody.backupCodes[1]!);
    expect(regen.backupCodes).toHaveLength(8);
    expect(regen.backupCodes[0]).not.toBe(confirmBody.backupCodes[0]);

    // 7. Brute-force lockout after maxFailedAttempts (3)
    await expect(twoFactor.verifyCode(signedUp.user.id, '000000')).rejects.toMatchObject({ code: 'AUTH_TOKEN_INVALID' });
    await expect(twoFactor.verifyCode(signedUp.user.id, '000000')).rejects.toMatchObject({ code: 'AUTH_TOKEN_INVALID' });
    await expect(twoFactor.verifyCode(signedUp.user.id, '000000')).rejects.toMatchObject({
      code: 'SECURITY_RATE_LIMITED',
    });

    // 8. Disable 2FA using one of the regenerated backup codes
    const disabled = await twoFactor.disable(signedUp.user.id, regen.backupCodes[0]!);
    expect(disabled.disabled).toBe(true);
    expect((await twoFactor.getStatus(signedUp.user.id)).enabled).toBe(false);

    await auth.destroy();
  });
});
