import { describe, expect, it, vi } from 'vitest';
import {
  SeaAuth,
  SeaAuthAuthenticationError,
  SeaAuthSecurityError,
  SeaAuthValidationError,
  createMemoryAdapter,
  hashTokenVerifier,
  type PasswordHasher,
} from '../src/index';

function createSpyHasher(): { hasher: PasswordHasher; verifySpy: ReturnType<typeof vi.fn> } {
  const verifySpy = vi.fn((password: string, encodedHash: string) => {
    const parts = encodedHash.split('$');
    return parts[2] === hashTokenVerifier(password);
  });

  const hasher: PasswordHasher = {
    algorithm: 'spy-hasher',
    hash(password: string) {
      return `spy$v1$${hashTokenVerifier(password)}`;
    },
    verify: verifySpy,
    needsRehash: () => false,
  };

  return { hasher, verifySpy };
}

describe('Phase 2 Core Authentication Security Test Suite', () => {
  it('blocks concurrent token replay attacks on password reset and email verification', async () => {
    const db = createMemoryAdapter();
    let verifyToken = '';
    let resetToken = '';

    const { hasher } = createSpyHasher();
    const auth = SeaAuth({
      database: db,
      password: { hasher },
      emailAndPassword: { requireEmailVerification: true },
      email: {
        sendVerificationEmail(ctx) {
          verifyToken = ctx.token;
        },
        sendPasswordResetEmail(ctx) {
          resetToken = ctx.token;
        },
      },
    });
    await auth.init();

    await auth.signUp({ email: 'replay@example.com', password: 'InitialPassword123!' });

    // Attempt concurrent verification replay
    const verifyAttempts = await Promise.allSettled([
      auth.verifyEmail({ token: verifyToken }),
      auth.verifyEmail({ token: verifyToken }),
    ]);
    expect(verifyAttempts.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
    expect(verifyAttempts.filter((r) => r.status === 'rejected')).toHaveLength(1);

    // Cross-purpose token confusion MUST fail
    await auth.requestPasswordReset({ email: 'replay@example.com' });
    await expect(auth.verifyEmail({ token: resetToken })).rejects.toThrowError(
      SeaAuthAuthenticationError
    );

    // Password reset replay MUST fail with AUTH_TOKEN_REPLAYED
    await auth.resetPassword({ token: resetToken, newPassword: 'BrandNewPassword456!' });
    await expect(
      auth.resetPassword({ token: resetToken, newPassword: 'AnotherPassword789!' })
    ).rejects.toMatchObject({ code: 'AUTH_TOKEN_REPLAYED' });
  });

  it('enforces abuse-resistant brute-force lockout scoped to (email, ip) without locking legitimate IPs', async () => {
    const db = createMemoryAdapter();
    const { hasher } = createSpyHasher();
    const suspiciousEvents: string[] = [];

    const auth = SeaAuth({
      database: db,
      password: { hasher },
      rateLimit: {
        maxRequests: 100,
        lockout: {
          enabled: true,
          maxFailedAttempts: 3,
          baseLockoutSeconds: 60,
          suspiciousThreshold: 4,
        },
      },
    });
    await auth.init();

    auth.events.on('security:suspicious', (e) => {
      suspiciousEvents.push(e.reason);
    });

    await auth.signUp({ email: 'victim@example.com', password: 'VictimPassword123!' });

    // Attacker fails 3 times from 198.51.100.99
    for (let i = 0; i < 3; i += 1) {
      await expect(
        auth.signIn({
          email: 'victim@example.com',
          password: 'WrongPassword!',
          ipAddress: '198.51.100.99',
        })
      ).rejects.toMatchObject({ code: 'AUTH_INVALID_CREDENTIALS' });
    }

    // 4th attempt from attacker IP is locked
    await expect(
      auth.signIn({
        email: 'victim@example.com',
        password: 'VictimPassword123!',
        ipAddress: '198.51.100.99',
      })
    ).rejects.toMatchObject({ code: 'SECURITY_ACCOUNT_LOCKED' });

    // Legitimate user from their own IP is NOT DoS-locked by attacker's attempts
    const legitLogin = await auth.signIn({
      email: 'victim@example.com',
      password: 'VictimPassword123!',
      ipAddress: '203.0.113.55',
    });
    expect(legitLogin.user.email).toBe('victim@example.com');

    // Distributed stuffing across another IP crosses suspicious threshold
    await expect(
      auth.signIn({
        email: 'victim@example.com',
        password: 'BadPassword!',
        ipAddress: '198.51.100.100',
      })
    ).rejects.toThrowError(SeaAuthAuthenticationError);
    expect(suspiciousEvents).toContain('credential_stuffing_velocity');
  });

  it('enforces request rate limiting and emits audit events', async () => {
    const db = createMemoryAdapter();
    const { hasher } = createSpyHasher();
    const rateLimitEvents: string[] = [];

    const auth = SeaAuth({
      database: db,
      password: { hasher },
      rateLimit: { enabled: true, window: '1m', maxRequests: 2 },
    });
    await auth.init();

    auth.events.on('security:rate_limited', (e) => {
      rateLimitEvents.push(e.action);
    });

    await auth.requestPasswordReset({ email: 'a@example.com', ipAddress: '192.0.2.10' });
    await auth.requestPasswordReset({ email: 'b@example.com', ipAddress: '192.0.2.10' });

    await expect(
      auth.requestPasswordReset({ email: 'c@example.com', ipAddress: '192.0.2.10' })
    ).rejects.toMatchObject({ code: 'SECURITY_RATE_LIMITED' });

    expect(rateLimitEvents).toEqual(['passwordReset']);
  });

  it('mitigates timing-based user enumeration by executing dummy verification on missing accounts', async () => {
    const db = createMemoryAdapter();
    const { hasher, verifySpy } = createSpyHasher();

    const auth = SeaAuth({
      database: db,
      password: { hasher },
      security: { timingMitigation: true },
    });
    await auth.init();

    await expect(
      auth.signIn({ email: 'does-not-exist@example.com', password: 'SomePassword123!' })
    ).rejects.toMatchObject({ code: 'AUTH_INVALID_CREDENTIALS' });

    expect(verifySpy).toHaveBeenCalledTimes(1);
  });

  it('blocks open redirects on signUp and requestPasswordReset and rejects prototype-polluting metadata', async () => {
    const db = createMemoryAdapter();
    const { hasher } = createSpyHasher();

    const auth = SeaAuth({
      database: db,
      password: { hasher },
      trustedOrigins: ['https://app.example.com'],
    });
    await auth.init();

    await expect(
      auth.signUp({
        email: 'open@example.com',
        password: 'ValidPassword123!',
        redirectTo: 'https://evil.phishing.site/steal',
      })
    ).rejects.toThrowError(SeaAuthSecurityError);

    await expect(
      auth.requestPasswordReset({
        email: 'open@example.com',
        redirectTo: '//evil.phishing.site/reset',
      })
    ).rejects.toThrowError(SeaAuthSecurityError);

    const maliciousMeta = JSON.parse('{"__proto__":{"isAdmin":true}}') as Record<string, unknown>;
    await expect(
      auth.signUp({
        email: 'proto@example.com',
        password: 'ValidPassword123!',
        metadata: maliciousMeta,
      })
    ).rejects.toThrowError(SeaAuthValidationError);
  });

  it('invalidates previous token immediately on session rotation and detects IP+UA context drift', async () => {
    const db = createMemoryAdapter();
    const { hasher } = createSpyHasher();
    const suspiciousReasons: string[] = [];

    const auth = SeaAuth({
      database: db,
      password: { hasher },
    });
    await auth.init();

    auth.events.on('security:suspicious', (e) => {
      suspiciousReasons.push(e.reason);
    });

    const signedUp = await auth.signUp({
      email: 'rotate@example.com',
      password: 'ValidPassword123!',
      ipAddress: '203.0.113.1',
      userAgent: 'Chrome/128.0 Mac',
    });

    // Context drift from completely different IP & User-Agent emits suspicious audit event
    await auth.getSession({
      sessionToken: signedUp.token!,
      ipAddress: '198.51.100.77',
      userAgent: 'curl/8.5.0',
    });
    expect(suspiciousReasons).toContain('session_context_drift');

    // Session rotation invalidates old token immediately
    const rotated = await auth.refreshSession({
      sessionToken: signedUp.token!,
      rotateToken: true,
    });
    expect(rotated.rotated).toBe(true);
    expect(rotated.token).not.toBe(signedUp.token);
    expect(await auth.getSession({ sessionToken: signedUp.token! })).toBeNull();
    expect(await auth.getSession({ sessionToken: rotated.token! })).not.toBeNull();
  });
});
