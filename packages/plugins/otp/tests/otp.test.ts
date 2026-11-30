import { describe, expect, it } from 'vitest';
import { createMemoryAdapter, SeaAuth } from 'sea-auth';
import { createAuthHandler } from '@sea-auth/http';
import {
  createMemoryOtpStore,
  emailOtpPlugin,
  generateNumericOtp,
  normalizeAndValidatePhone,
  otpPlugin,
  phoneOtpPlugin,
  type OtpDeliveryContext,
  type OtpExtension,
} from '../src/index';

const TEST_SECRET = 'phase5-otp-test-secret-with-plenty-of-entropy-1234567890';
const FAST_PASSWORD_CONFIG = {
  argon2id: { memoryCost: 12288, timeCost: 2, parallelism: 1 },
} as const;

describe('Phase 5 — @sea-auth/otp (Email OTP & Phone OTP)', () => {
  it('generates unbiased numeric codes and validates E.164 phone numbers', () => {
    const code6 = generateNumericOtp(6);
    expect(code6).toMatch(/^\d{6}$/);
    const code8 = generateNumericOtp(8);
    expect(code8).toMatch(/^\d{8}$/);

    expect(normalizeAndValidatePhone('+62 812-3456-7890')).toBe('+6281234567890');
    expect(() => normalizeAndValidatePhone('081234567890')).toThrow();
    expect(() => normalizeAndValidatePhone('+0123456')).toThrow();
  });

  it('verifies Email OTP & Phone OTP over HTTP, stores only salted hashes, and enforces cooldown & maxAttempts lockout', async () => {
    const delivered: OtpDeliveryContext[] = [];
    const store = createMemoryOtpStore();

    const auth = SeaAuth({
      secret: TEST_SECRET,
      database: createMemoryAdapter(),
      trustedOrigins: ['https://app.example.com'],
      password: FAST_PASSWORD_CONFIG,
      plugins: [
        otpPlugin({
          store,
          digits: 6,
          maxAttempts: 3,
          resendCooldownSeconds: 30,
          sendEmailOtp: (ctx) => {
            delivered.push(ctx);
          },
          sendPhoneOtp: (ctx) => {
            delivered.push(ctx);
          },
        }),
      ],
    });
    await auth.init();

    const handler = createAuthHandler(auth);
    const otp = auth.getExtension<OtpExtension>('otp')!;

    // 1. Send Email OTP via HTTP
    const sendEmailRes = await handler(
      new Request('https://app.example.com/api/auth/otp/email/send', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'budi@example.com' }),
      })
    );
    expect(sendEmailRes.status).toBe(200);
    expect(delivered).toHaveLength(1);
    const emailCode = delivered[0]!.code;

    // Confirm plaintext OTP is never stored
    const storedEmailRec = await store.findLatest('email', 'budi@example.com', 'sign_in');
    expect(storedEmailRec).not.toBeNull();
    expect(storedEmailRec!.codeHash).not.toContain(emailCode);

    // 2. Resend cooldown blocks immediate re-send
    await expect(
      otp.send({ channel: 'email', identifier: 'budi@example.com' })
    ).rejects.toMatchObject({ code: 'SECURITY_RATE_LIMITED' });

    // 3. Verify Email OTP via HTTP -> returns Core session + Set-Cookie
    const verifyEmailRes = await handler(
      new Request('https://app.example.com/api/auth/otp/email/verify', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'budi@example.com', code: emailCode }),
      })
    );
    expect(verifyEmailRes.status).toBe(200);
    const setCookie = verifyEmailRes.headers.get('set-cookie')!;
    const session = await auth.getSession({ headers: new Headers({ cookie: setCookie.split(';')[0]! }) });
    expect(session?.user.email).toBe('budi@example.com');
    expect(session?.user.emailVerified).toBe(true);

    // 4. Replay of consumed OTP is rejected
    await expect(
      otp.verify({ channel: 'email', identifier: 'budi@example.com', code: emailCode })
    ).rejects.toMatchObject({ code: 'AUTH_TOKEN_INVALID' });

    // 5. Phone OTP flow + maxAttempts lockout invalidation
    await otp.send({ channel: 'phone', identifier: '+62 812-3456-7890' });
    const phoneCode = delivered[1]!.code;
    const wrongCode = phoneCode === '000000' ? '111111' : '000000';

    await expect(
      otp.verify({ channel: 'phone', identifier: '+6281234567890', code: wrongCode })
    ).rejects.toMatchObject({ code: 'AUTH_TOKEN_INVALID' });
    await expect(
      otp.verify({ channel: 'phone', identifier: '+6281234567890', code: wrongCode })
    ).rejects.toMatchObject({ code: 'AUTH_TOKEN_INVALID' });
    // 3rd wrong attempt triggers lockout & invalidates the challenge!
    await expect(
      otp.verify({ channel: 'phone', identifier: '+6281234567890', code: wrongCode })
    ).rejects.toMatchObject({ code: 'SECURITY_RATE_LIMITED' });
    // Even the real code no longer works because the challenge was destroyed!
    await expect(
      otp.verify({ channel: 'phone', identifier: '+6281234567890', code: phoneCode })
    ).rejects.toMatchObject({ code: 'AUTH_TOKEN_INVALID' });

    await auth.destroy();
  });

  it('supports dedicated emailOtpPlugin and phoneOtpPlugin presets', async () => {
    const emailCodes: string[] = [];
    const authEmail = SeaAuth({
      secret: TEST_SECRET,
      database: createMemoryAdapter(),
      password: FAST_PASSWORD_CONFIG,
      plugins: [emailOtpPlugin({ sendEmailOtp: (ctx) => { emailCodes.push(ctx.code); } })],
    });
    await authEmail.init();
    const extE = authEmail.getExtension<OtpExtension>('otp')!;
    await extE.send({ channel: 'email', identifier: 'preset@example.com', purpose: 'verify_contact' });
    const verifiedE = await extE.verify({
      channel: 'email',
      identifier: 'preset@example.com',
      code: emailCodes[0]!,
      purpose: 'verify_contact',
    });
    expect(verifiedE.verified).toBe(true);
    expect(verifiedE.session).toBeUndefined();
    await authEmail.destroy();

    const phoneCodes: string[] = [];
    const authPhone = SeaAuth({
      secret: TEST_SECRET,
      database: createMemoryAdapter(),
      password: FAST_PASSWORD_CONFIG,
      plugins: [phoneOtpPlugin({ sendPhoneOtp: (ctx) => { phoneCodes.push(ctx.code); } })],
    });
    await authPhone.init();
    const extP = authPhone.getExtension<OtpExtension>('otp')!;
    await extP.send({ channel: 'phone', identifier: '+14155552671' });
    const verifiedP = await extP.verify({
      channel: 'phone',
      identifier: '+14155552671',
      code: phoneCodes[0]!,
    });
    expect(verifiedP.verified).toBe(true);
    expect(verifiedP.user?.metadata).toMatchObject({ phone: '+14155552671', phoneVerified: true });
    await authPhone.destroy();
  });
});
