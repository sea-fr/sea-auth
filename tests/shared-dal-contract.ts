import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  SeaAuth,
  SeaAuthDatabaseError,
  SeaAuthValidationError,
  type CoreDatabaseAdapter,
} from 'sea-auth';

export interface DalContractSuiteOptions {
  readonly suiteName: string;
  readonly createAdapter: () => Promise<CoreDatabaseAdapter> | CoreDatabaseAdapter;
  readonly cleanup?: () => Promise<void> | void;
  readonly expectAccounts?: boolean;
  readonly expectTransactions?: boolean;
}

const TEST_SECRET = 'sea_auth_contract_test_secret_minimum_32_bytes_ok';

/**
 * Shared Sea Auth DAL contract & security suite.
 * Verifies identical behavioral guarantees across Native Drivers, Drizzle ORM, and Prisma ORM.
 */
export function runSharedDalContractSuite(options: DalContractSuiteOptions): void {
  describe(`DAL Contract: ${options.suiteName}`, () => {
    let adapter: CoreDatabaseAdapter;

    beforeEach(async () => {
      adapter = await options.createAdapter();
    });

    afterEach(async () => {
      await adapter?.disconnect?.();
      await options.cleanup?.();
    });

    it('passes healthCheck()', async () => {
      if (!adapter.healthCheck) return;
      const health = await adapter.healthCheck();
      expect(health.ok).toBe(true);
      expect(health.latencyMs).toBeGreaterThanOrEqual(0);
    });

    it('performs User CRUD and enforces unique email conflict', async () => {
      const created = await adapter.users.create({
        id: 'usr_1',
        email: 'ada@example.com',
        emailVerified: false,
        name: 'Ada Lovelace',
        passwordHash: '$argon2id$v=19$m=19456,t=2,p=1$salt$hash',
        passwordUpdatedAt: new Date('2026-01-01T00:00:00.000Z'),
        metadata: { role: 'engineer', tier: 2 },
      });

      expect(created.id).toBe('usr_1');
      expect(created.email).toBe('ada@example.com');
      expect(created.emailVerified).toBe(false);
      expect(created.metadata).toEqual({ role: 'engineer', tier: 2 });

      const byId = await adapter.users.findById('usr_1');
      expect(byId?.email).toBe('ada@example.com');

      const byEmail = await adapter.users.findByEmail('ada@example.com');
      expect(byEmail?.id).toBe('usr_1');

      // Duplicate email must throw normalized DATABASE_CONFLICT
      await expect(async () => {
        await adapter.users.create({
          id: 'usr_2',
          email: 'ada@example.com',
          emailVerified: false,
          name: 'Duplicate',
          passwordHash: null,
          passwordUpdatedAt: null,
        });
      }).rejects.toSatisfy(
        (err: unknown) => err instanceof SeaAuthDatabaseError && err.code === 'DATABASE_CONFLICT'
      );

      const updated = await adapter.users.update('usr_1', {
        emailVerified: true,
        name: 'Ada Byron',
        metadata: { role: 'architect' },
      });
      expect(updated?.emailVerified).toBe(true);
      expect(updated?.name).toBe('Ada Byron');
      expect(updated?.metadata).toEqual({ role: 'architect' });

      expect(await adapter.users.update('usr_missing', { name: 'Ghost' })).toBeNull();
      expect(await adapter.users.delete('usr_missing')).toBe(false);
      expect(await adapter.users.delete('usr_1')).toBe(true);
      expect(await adapter.users.findById('usr_1')).toBeNull();
    });

    it('manages Sessions (lookup by tokenHash, ordering, rotation, bulk revoke, expiry cleanup)', async () => {
      await adapter.users.create({
        id: 'usr_s1',
        email: 'sessions@example.com',
        emailVerified: true,
        name: 'Session User',
        passwordHash: null,
        passwordUpdatedAt: null,
      });

      const now = Date.now();
      const s1 = await adapter.sessions.create({
        id: 'ses_1',
        userId: 'usr_s1',
        tokenHash: 'hash_ses_1',
        expiresAt: new Date(now + 60_000),
        absoluteExpiresAt: new Date(now + 3_600_000),
        ipAddress: '127.0.0.1',
        userAgent: 'SeaAuthTest/1.0',
        device: { browser: 'Chrome', os: 'Linux', type: 'desktop' },
        metadata: { geo: 'ID' },
      });

      const s2 = await adapter.sessions.create({
        id: 'ses_2',
        userId: 'usr_s1',
        tokenHash: 'hash_ses_2',
        expiresAt: new Date(now + 60_000),
        absoluteExpiresAt: new Date(now + 3_600_000),
      });

      const expired = await adapter.sessions.create({
        id: 'ses_exp',
        userId: 'usr_s1',
        tokenHash: 'hash_ses_exp',
        expiresAt: new Date(now - 5_000),
        absoluteExpiresAt: new Date(now + 60_000),
      });

      expect(s1.device).toEqual({ browser: 'Chrome', os: 'Linux', type: 'desktop' });
      expect(s1.metadata).toEqual({ geo: 'ID' });
      expect((await adapter.sessions.findByTokenHash('hash_ses_1'))?.id).toBe('ses_1');

      // Rotate tokenHash
      const rotated = await adapter.sessions.update('ses_1', {
        tokenHash: 'hash_ses_1_rotated',
        lastActiveAt: new Date(now + 1_000),
      });
      expect(rotated?.tokenHash).toBe('hash_ses_1_rotated');
      expect(await adapter.sessions.findByTokenHash('hash_ses_1')).toBeNull();
      expect((await adapter.sessions.findByTokenHash('hash_ses_1_rotated'))?.id).toBe('ses_1');

      // Revoke s2 — findByUserId must exclude revoked sessions
      await adapter.sessions.update(s2.id, { revokedAt: new Date(now) });
      const activeList = await adapter.sessions.findByUserId('usr_s1');
      expect(activeList.map((s) => s.id)).not.toContain('ses_2');
      expect(activeList.map((s) => s.id)).toContain('ses_1');

      // Delete expired & revoked sessions
      const cleaned = await adapter.sessions.deleteExpired(new Date(now));
      expect(cleaned).toBeGreaterThanOrEqual(2);
      expect(await adapter.sessions.findById(expired.id)).toBeNull();
      expect(await adapter.sessions.findById(s2.id)).toBeNull();

      // Create another session and revoke all except ses_1
      await adapter.sessions.create({
        id: 'ses_3',
        userId: 'usr_s1',
        tokenHash: 'hash_ses_3',
        expiresAt: new Date(now + 60_000),
        absoluteExpiresAt: new Date(now + 3_600_000),
      });
      const revokedCount = await adapter.sessions.deleteByUserId('usr_s1', 'ses_1');
      expect(revokedCount).toBe(1);
      expect(await adapter.sessions.findById('ses_1')).not.toBeNull();
      expect(await adapter.sessions.findById('ses_3')).toBeNull();
    });

    it('consumes verification tokens atomically and blocks concurrent replay attacks', async () => {
      await adapter.users.create({
        id: 'usr_v1',
        email: 'verify@example.com',
        emailVerified: false,
        name: null,
        passwordHash: null,
        passwordUpdatedAt: null,
      });

      const now = new Date();
      await adapter.verificationTokens.create({
        id: 'tok_1',
        userId: 'usr_v1',
        identifier: 'verify@example.com',
        purpose: 'email_verification',
        tokenHash: 'ver_hash_1',
        expiresAt: new Date(now.getTime() + 60_000),
      });

      // Purpose isolation
      expect(
        await adapter.verificationTokens.findByTokenHash('ver_hash_1', 'password_reset')
      ).toBeNull();

      // Concurrent replay race: only 1 of 5 simultaneous attempts may succeed
      const attempts = await Promise.all(
        Array.from({ length: 5 }, () =>
          adapter.verificationTokens.consumeByTokenHash('ver_hash_1', 'email_verification', now)
        )
      );
      const winners = attempts.filter((r) => r !== null);
      expect(winners).toHaveLength(1);
      expect(winners[0]?.id).toBe('tok_1');
      expect(winners[0]?.consumedAt).toBeInstanceOf(Date);

      // Expired token cannot be consumed
      await adapter.verificationTokens.create({
        id: 'tok_exp',
        userId: 'usr_v1',
        identifier: 'verify@example.com',
        purpose: 'password_reset',
        tokenHash: 'ver_hash_exp',
        expiresAt: new Date(now.getTime() - 10_000),
      });
      expect(
        await adapter.verificationTokens.consumeByTokenHash('ver_hash_exp', 'password_reset', now)
      ).toBeNull();

      const purged = await adapter.verificationTokens.deleteExpired(now);
      expect(purged).toBe(2);
    });

    if (options.expectAccounts) {
      it('performs linked Account CRUD and enforces unique (providerId, accountId)', async () => {
        expect(adapter.accounts).toBeDefined();
        const accounts = adapter.accounts!;

        await adapter.users.create({
          id: 'usr_a1',
          email: 'oauth@example.com',
          emailVerified: true,
          name: 'OAuth User',
          passwordHash: null,
          passwordUpdatedAt: null,
        });

        const acc = await accounts.create({
          id: 'acc_1',
          userId: 'usr_a1',
          providerId: 'github',
          accountId: 'gh_1001',
          accessToken: 'gho_initial',
          scope: 'read:user user:email',
        });

        expect(acc.providerId).toBe('github');
        expect(acc.accountId).toBe('gh_1001');
        expect((await accounts.findByProviderAccount('github', 'gh_1001'))?.id).toBe('acc_1');

        // Unique (providerId, accountId) conflict
        await expect(async () => {
          await accounts.create({
            id: 'acc_dup',
            userId: 'usr_a1',
            providerId: 'github',
            accountId: 'gh_1001',
          });
        }).rejects.toSatisfy(
          (err: unknown) => err instanceof SeaAuthDatabaseError && err.code === 'DATABASE_CONFLICT'
        );

        const updated = await accounts.update('acc_1', {
          accessToken: 'gho_refreshed',
          refreshToken: 'ghr_refresh',
        });
        expect(updated?.accessToken).toBe('gho_refreshed');
        expect(updated?.refreshToken).toBe('ghr_refresh');

        expect((await accounts.findByUserId('usr_a1')).map((a) => a.id)).toEqual(['acc_1']);
        expect(await accounts.deleteByUserId('usr_a1')).toBe(1);
        expect(await accounts.findById('acc_1')).toBeNull();
      });
    }

    if (options.expectTransactions !== false) {
      it('commits successful transactions and rolls back failed transactions atomically', async () => {
        expect(adapter.transaction).toBeDefined();

        // Rollback test
        await expect(
          adapter.transaction!(async (tx) => {
            await tx.users.create({
              id: 'usr_tx_rollback',
              email: 'rollback@example.com',
              emailVerified: false,
              name: 'Will Rollback',
              passwordHash: null,
              passwordUpdatedAt: null,
            });
            throw new Error('intentional rollback');
          })
        ).rejects.toThrow('intentional rollback');

        expect(await adapter.users.findById('usr_tx_rollback')).toBeNull();

        // Commit test
        const committed = await adapter.transaction!(async (tx) => {
          return tx.users.create({
            id: 'usr_tx_commit',
            email: 'commit@example.com',
            emailVerified: true,
            name: 'Committed',
            passwordHash: null,
            passwordUpdatedAt: null,
          });
        });

        expect(committed.id).toBe('usr_tx_commit');
        expect((await adapter.users.findById('usr_tx_commit'))?.email).toBe('commit@example.com');
      });
    }

    it('runs the complete SeaAuth end-to-end authentication lifecycle', async () => {
      let verificationToken = '';
      let resetToken = '';

      const auth = SeaAuth({
        secret: TEST_SECRET,
        database: adapter,
        password: {
          argon2id: { memoryCost: 19456, timeCost: 2, parallelism: 1 },
        },
        emailAndPassword: {
          requireEmailVerification: true,
        },
        email: {
          sendVerificationEmail: ({ token }) => {
            verificationToken = token;
          },
          sendPasswordResetEmail: ({ token }) => {
            resetToken = token;
          },
        },
      });

      const signedUp = await auth.signUp({
        email: 'lifecycle@example.com',
        password: 'StrongPassword!2026',
        name: 'Lifecycle User',
      });
      expect(signedUp.user.email).toBe('lifecycle@example.com');
      expect('passwordHash' in signedUp.user).toBe(false);
      expect(verificationToken.length).toBeGreaterThan(20);

      const verified = await auth.verifyEmail({ token: verificationToken });
      expect(verified.user.emailVerified).toBe(true);

      const signedIn = await auth.signIn({
        email: 'lifecycle@example.com',
        password: 'StrongPassword!2026',
      });
      expect(signedIn.token.length).toBeGreaterThan(20);

      const validated = await auth.getSession({ sessionToken: signedIn.token });
      expect(validated?.user.id).toBe(signedUp.user.id);

      const refreshed = await auth.refreshSession({
        sessionToken: signedIn.token,
        rotateToken: true,
      });
      expect(refreshed.token).toBeDefined();
      expect(refreshed.token).not.toBe(signedIn.token);

      await auth.requestPasswordReset({ email: 'lifecycle@example.com' });
      expect(resetToken.length).toBeGreaterThan(20);

      await auth.resetPassword({
        token: resetToken,
        newPassword: 'EvenStrongerPassword!2027',
      });

      // Old session revoked after password reset
      expect(await auth.getSession({ sessionToken: refreshed.token! })).toBeNull();

      const reSignedIn = await auth.signIn({
        email: 'lifecycle@example.com',
        password: 'EvenStrongerPassword!2027',
      });

      await auth.deleteAccount({
        sessionToken: reSignedIn.token,
        currentPassword: 'EvenStrongerPassword!2027',
      });
      expect(await adapter.users.findById(signedUp.user.id)).toBeNull();
    });

    it('blocks SQL/NoSQL injection payloads via strict typing and parameterized queries', async () => {
      // Malicious SQL string must be stored/queried strictly as a literal string
      const sqlPayload = "attacker' OR '1'='1'; DROP TABLE sea_auth_users; --";
      expect(await adapter.users.findByEmail(sqlPayload)).toBeNull();

      // Non-string operator object (NoSQL injection attempt) must be rejected cleanly
      const operatorObject = { $ne: '' } as unknown as string;
      if (adapter.name !== 'memory' && adapter.name !== 'sea-auth-memory') {
        await expect(async () => {
          await adapter.users.findByEmail(operatorObject);
        }).rejects.toThrow(SeaAuthValidationError);
      }
    });
  });
}
