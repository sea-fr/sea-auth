import { describe, expect, it } from 'vitest';
import {
  SeaAuth,
  SeaAuthAuthenticationError,
  createArgon2idHasher,
  createMemoryAdapter,
  hashTokenVerifier,
  type EmailDeliveryContext,
  type PasswordHasher,
} from '../src/index';

/**
 * Fast deterministic test hasher for lifecycle tests where Argon2id itself is already
 * thoroughly tested in security-primitives.test.ts and dedicated rehash tests below.
 */
function createFastTestHasher(versionTag = 'v1'): PasswordHasher {
  return {
    algorithm: `test-${versionTag}`,
    hash(password: string) {
      return `test$${versionTag}$${hashTokenVerifier(password)}`;
    },
    verify(password: string, encodedHash: string) {
      const parts = encodedHash.split('$');
      return parts[2] === hashTokenVerifier(password);
    },
    needsRehash(encodedHash: string) {
      return !encodedHash.startsWith(`test$${versionTag}$`);
    },
  };
}

describe('Phase 2 Core Authentication Lifecycle', () => {
  it('completes full signUp -> email verification -> signIn -> getSession -> updateAccount -> changePassword -> signOut -> deleteAccount lifecycle', async () => {
    const db = createMemoryAdapter();
    const sentEmails: Array<{ kind: string; ctx: EmailDeliveryContext }> = [];
    const auditLog: string[] = [];

    const auth = SeaAuth({
      database: db,
      trustedOrigins: ['https://app.example.com'],
      emailAndPassword: {
        enabled: true,
        minPasswordLength: 10,
        requireEmailVerification: true,
      },
      password: {
        hasher: createFastTestHasher('v1'),
      },
      email: {
        sendVerificationEmail(ctx) {
          sentEmails.push({ kind: 'verify', ctx });
        },
        sendPasswordResetEmail(ctx) {
          sentEmails.push({ kind: 'reset', ctx });
        },
      },
    });

    auth.events.on('user:created', () => {
      auditLog.push('user:created');
    });
    auth.events.on('user:email_verified', () => {
      auditLog.push('user:email_verified');
    });
    auth.events.on('session:created', () => {
      auditLog.push('session:created');
    });
    auth.events.on('security:password_changed', () => {
      auditLog.push('security:password_changed');
    });
    auth.events.on('user:deleted', () => {
      auditLog.push('user:deleted');
    });

    await auth.init();

    // 1. Sign Up
    const signUpRes = await auth.signUp({
      name: 'Ada Lovelace',
      email: '  ADA@Example.com ',
      password: 'StrongPassword123!',
      redirectTo: '/welcome',
    });

    expect(signUpRes.user.email).toBe('ada@example.com');
    expect(signUpRes.user.name).toBe('Ada Lovelace');
    expect(signUpRes.user.emailVerified).toBe(false);
    expect(signUpRes.session).toBeNull(); // requireEmailVerification=true prevents auto sign-in
    expect('passwordHash' in signUpRes.user).toBe(false);
    expect(sentEmails).toHaveLength(1);

    // 2. Sign In before verification MUST be blocked
    await expect(
      auth.signIn({ email: 'ada@example.com', password: 'StrongPassword123!' })
    ).rejects.toThrowError(SeaAuthAuthenticationError);

    // 3. Verify Email
    const verifyToken = sentEmails[0]!.ctx.token;
    const verifyRes = await auth.verifyEmail({ token: verifyToken });
    expect(verifyRes.verified).toBe(true);
    expect(verifyRes.user.emailVerified).toBe(true);

    // 4. Sign In (stores ONLY SHA-256 hash of session token, never plaintext token)
    const signInRes = await auth.signIn({
      email: 'ada@example.com',
      password: 'StrongPassword123!',
      ipAddress: '203.0.113.10',
      userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/128.0.0.0',
    });

    expect(signInRes.token.length).toBeGreaterThanOrEqual(43);
    expect(signInRes.setCookie).toContain('HttpOnly');
    expect(signInRes.session.device?.browser).toBe('Chrome');
    expect(signInRes.session.device?.os).toBe('macOS');
    expect('tokenHash' in signInRes.session).toBe(false);

    const storedSession = await db.sessions.findById(signInRes.session.id);
    expect(storedSession?.tokenHash).toBe(hashTokenVerifier(signInRes.token));
    expect(storedSession?.tokenHash).not.toBe(signInRes.token);

    // 5. Get Session & Get User via Cookie Header
    const authHeaders = new Headers({
      cookie: `sea_auth_session=${signInRes.token}`,
    });
    const sessionCheck = await auth.getSession({ headers: authHeaders });
    expect(sessionCheck?.user.id).toBe(signUpRes.user.id);
    const userOnly = await auth.getUser({ headers: authHeaders });
    expect(userOnly?.email).toBe('ada@example.com');

    // 6. Update Account
    const updatedUser = await auth.updateAccount({
      headers: authHeaders,
      name: 'Countess Ada',
      metadata: { locale: 'en-GB' },
    });
    expect(updatedUser.name).toBe('Countess Ada');
    expect(updatedUser.metadata?.['locale']).toBe('en-GB');

    // 7. Change Password -> rotates current session token & invalidates old token
    const changed = await auth.changePassword({
      headers: authHeaders,
      currentPassword: 'StrongPassword123!',
      newPassword: 'EvenStrongerPassword456!',
    });
    expect(changed.token).not.toBe(signInRes.token);
    expect(await auth.getSession({ sessionToken: signInRes.token })).toBeNull();
    expect(await auth.getSession({ sessionToken: changed.token })).not.toBeNull();

    // 8. Sign Out -> revokes session
    const out = await auth.signOut({ sessionToken: changed.token });
    expect(out.revoked).toBe(true);
    expect(out.clearCookie).toContain('Max-Age=0');
    expect(await auth.getSession({ sessionToken: changed.token })).toBeNull();

    // 9. Sign In with new password & Delete Account
    const reSignedIn = await auth.signIn({
      email: 'ada@example.com',
      password: 'EvenStrongerPassword456!',
    });
    const deleted = await auth.deleteAccount({
      sessionToken: reSignedIn.token,
      currentPassword: 'EvenStrongerPassword456!',
    });
    expect(deleted.deleted).toBe(true);
    expect(await auth.getSession({ sessionToken: reSignedIn.token })).toBeNull();
    expect(await db.users.findByEmail('ada@example.com')).toBeNull();

    expect(auditLog).toEqual([
      'user:created',
      'user:email_verified',
      'session:created',
      'security:password_changed',
      'session:created',
      'user:deleted',
    ]);

    await auth.destroy();
  });

  it('transparently rehashes stored Argon2id password on sign-in when security parameters are upgraded', async () => {
    const db = createMemoryAdapter();
    const olderHasher = createArgon2idHasher({ memoryCost: 12288, timeCost: 2, parallelism: 1, hashLength: 32 });
    const strongerHasher = createArgon2idHasher({ memoryCost: 16384, timeCost: 2, parallelism: 1, hashLength: 32 });

    const authV1 = SeaAuth({ database: db, password: { hasher: olderHasher } });
    await authV1.init();
    const created = await authV1.signUp({
      email: 'rehash@example.com',
      password: 'MyArgon2Password!',
    });

    const beforeUser = await db.users.findById(created.user.id);
    expect(beforeUser?.passwordHash).toContain('m=12288');

    const authV2 = SeaAuth({ database: db, password: { hasher: strongerHasher, rehashOnSignIn: true } });
    await authV2.init();
    const signedIn = await authV2.signIn({
      email: 'rehash@example.com',
      password: 'MyArgon2Password!',
    });

    expect(signedIn.passwordRehashed).toBe(true);
    const afterUser = await db.users.findById(created.user.id);
    expect(afterUser?.passwordHash).toContain('m=16384');
    expect(await strongerHasher.verify('MyArgon2Password!', afterUser!.passwordHash!)).toBe(true);
  });

  it('manages multi-device sessions, concurrent session caps, ownership-checked revocation, and password reset revocation', async () => {
    const db = createMemoryAdapter();
    let capturedResetToken = '';

    const auth = SeaAuth({
      database: db,
      session: { maxConcurrentSessions: 2 },
      password: { hasher: createFastTestHasher('v1') },
      email: {
        sendPasswordResetEmail(ctx) {
          capturedResetToken = ctx.token;
        },
      },
    });
    await auth.init();

    const u1 = await auth.signUp({ email: 'multi@example.com', password: 'PasswordOne123!' });
    const u2 = await auth.signUp({ email: 'other@example.com', password: 'PasswordTwo123!' });

    const s2 = await auth.signIn({
      email: 'multi@example.com',
      password: 'PasswordOne123!',
      userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0) Safari/604.1',
    });
    // Third session evicts oldest (u1.token) because maxConcurrentSessions=2
    const s3 = await auth.signIn({
      email: 'multi@example.com',
      password: 'PasswordOne123!',
      userAgent: 'Firefox/130.0 (X11; Linux x86_64)',
    });

    expect(await auth.getSession({ sessionToken: u1.token! })).toBeNull();
    const active = await auth.listSessions({ sessionToken: s3.token });
    expect(active).toHaveLength(2);
    expect(active.find((s) => s.id === s3.session.id)?.isCurrent).toBe(true);

    // Cross-user IDOR defense: u2 MUST NOT be able to revoke u1's session
    const crossRevoke = await auth.revokeSession({
      sessionToken: u2.token!,
      sessionId: s2.session.id,
    });
    expect(crossRevoke).toBe(false);
    expect(await auth.getSession({ sessionToken: s2.token })).not.toBeNull();

    // Password reset revokes ALL active sessions across devices
    const reqNonExistent = await auth.requestPasswordReset({ email: 'ghost@example.com' });
    const reqReal = await auth.requestPasswordReset({ email: 'multi@example.com' });
    expect(reqNonExistent).toEqual(reqReal); // Anti-enumeration identical payload
    expect(capturedResetToken.length).toBeGreaterThan(20);

    const resetResult = await auth.resetPassword({
      token: capturedResetToken,
      newPassword: 'ResetPassword999!',
    });
    expect(resetResult.reset).toBe(true);
    expect(resetResult.revokedSessions).toBe(2);
    expect(await auth.getSession({ sessionToken: s2.token })).toBeNull();
    expect(await auth.getSession({ sessionToken: s3.token })).toBeNull();
  });
});
