import { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import { createSqliteAdapter } from '@sea-auth/sqlite';
import {
  SeaAuth,
  SeaAuthDatabaseError,
  SeaAuthValidationError,
  type EmailDeliveryContext,
} from 'sea-auth';

describe('@sea-auth/sqlite — real node:sqlite (DatabaseSync) integration', () => {
  const openDbs: DatabaseSync[] = [];

  function openMemoryDb(): DatabaseSync {
    const db = new DatabaseSync(':memory:');
    openDbs.push(db);
    return db;
  }

  afterEach(() => {
    while (openDbs.length > 0) {
      const db = openDbs.pop();
      try {
        db?.close();
      } catch {
        // Ignore already-closed db
      }
    }
  });

  it('executes real SQLite DDL migrations (up, idempotency, down, re-up) and healthCheck', async () => {
    const db = openMemoryDb();
    const adapter = createSqliteAdapter(db, { tablePrefix: 'test_auth_' });

    const health = await adapter.healthCheck!();
    expect(health.ok).toBe(true);

    const status0 = await adapter.migrations.status();
    expect(status0.applied).toHaveLength(0);
    expect(status0.pending).toHaveLength(1);

    const applied = await adapter.migrations.up();
    expect(applied).toEqual(['001_initial_core_auth']);

    // Idempotent second call
    expect(await adapter.migrations.up()).toEqual([]);

    // Verify tables actually exist in sqlite_master
    const tables = db
      .prepare(`SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'test_auth_%'`)
      .all() as Array<{ name: string }>;
    const names = tables.map((t) => t.name).sort();
    expect(names).toEqual([
      'test_auth_migrations',
      'test_auth_sessions',
      'test_auth_users',
      'test_auth_verification_tokens',
    ]);

    // Roll back and re-apply
    expect(await adapter.migrations.down(1)).toEqual(['001_initial_core_auth']);
    expect(await adapter.migrations.up()).toEqual(['001_initial_core_auth']);
  });

  it('runs full SeaAuth lifecycle end-to-end on real SQLite with foreign-key cascade', async () => {
    const db = openMemoryDb();
    const adapter = createSqliteAdapter(db, { autoMigrate: true });
    const sentVerifications: EmailDeliveryContext[] = [];
    const sentResets: EmailDeliveryContext[] = [];

    const auth = SeaAuth({
      environment: 'test',
      database: adapter,
      password: { argon2id: { memoryCost: 12288, timeCost: 2, parallelism: 1 } },
      emailAndPassword: { requireEmailVerification: true },
      email: {
        sendVerificationEmail(ctx) {
          sentVerifications.push(ctx);
        },
        sendPasswordResetEmail(ctx) {
          sentResets.push(ctx);
        },
      },
    });

    await auth.init();

    // 1. Sign Up + Verification Token created in real SQLite
    const signUpRes = await auth.signUp({
      email: 'Marina.Sari@Example.COM',
      password: 'CorrectHorseBattery99!',
      name: 'Marina Sari',
    });
    expect(signUpRes.user.email).toBe('marina.sari@example.com');
    expect(signUpRes.user.emailVerified).toBe(false);
    expect(sentVerifications).toHaveLength(1);

    // 2. Verify email using single-use token; replay must fail atomically
    const verifyToken = sentVerifications[0]!.token;
    const verifiedRes = await auth.verifyEmail({ token: verifyToken });
    expect(verifiedRes.verified).toBe(true);
    expect(verifiedRes.user.emailVerified).toBe(true);
    await expect(auth.verifyEmail({ token: verifyToken })).rejects.toMatchObject({
      code: 'AUTH_TOKEN_REPLAYED',
    });

    // 3. Sign In creates server-side session with SHA-256 hash stored in SQLite
    const signInRes = await auth.signIn({
      email: 'marina.sari@example.com',
      password: 'CorrectHorseBattery99!',
      ipAddress: '203.0.113.10',
      userAgent: 'SeaAuthTest/1.0',
    });
    expect(signInRes.token).toBeTruthy();

    // Verify raw session token is NOT stored in SQLite
    const rawSessionRow = db
      .prepare(`SELECT token_hash FROM "sea_auth_sessions" WHERE id = ?`)
      .get(signInRes.session.id) as { token_hash: string };
    expect(rawSessionRow.token_hash).not.toBe(signInRes.token);
    expect(rawSessionRow.token_hash).toHaveLength(64);

    // 4. Validate + rotate session token
    const rotated = await auth.refreshSession({
      sessionToken: signInRes.token,
      rotateToken: true,
    });
    expect(rotated.rotated).toBe(true);
    expect(rotated.token).toBeTruthy();
    expect(rotated.token).not.toBe(signInRes.token);
    expect(await auth.getSession({ sessionToken: signInRes.token })).toBeNull();
    const resolved = await auth.getSession({ sessionToken: rotated.token! });
    expect(resolved?.user.id).toBe(signUpRes.user.id);

    // 5. Forgot & Reset Password (revokes existing sessions)
    await auth.requestPasswordReset({ email: 'marina.sari@example.com' });
    expect(sentResets).toHaveLength(1);
    await auth.resetPassword({
      token: sentResets[0]!.token,
      newPassword: 'UpdatedVaultPassword88!',
    });
    expect(await auth.getSession({ sessionToken: rotated.token! })).toBeNull();

    // 6. Sign In with new password, then delete account and verify ON DELETE CASCADE
    const secondSignIn = await auth.signIn({
      email: 'marina.sari@example.com',
      password: 'UpdatedVaultPassword88!',
    });
    expect(await auth.getSession({ sessionToken: secondSignIn.token })).not.toBeNull();

    await auth.deleteAccount({
      sessionToken: secondSignIn.token,
      currentPassword: 'UpdatedVaultPassword88!',
    });

    const remainingSessions = db
      .prepare(`SELECT COUNT(*) AS cnt FROM "sea_auth_sessions" WHERE user_id = ?`)
      .get(signUpRes.user.id) as { cnt: number };
    expect(remainingSessions.cnt).toBe(0);
  });

  it('maps real SQLite unique violations to DATABASE_CONFLICT and supports rollback & nested savepoints', async () => {
    const db = openMemoryDb();
    const adapter = createSqliteAdapter(db);
    await adapter.migrations.up();

    await adapter.users.create({
      id: 'usr_1',
      email: 'unique@example.com',
      emailVerified: true,
      name: 'First',
      passwordHash: null,
      passwordUpdatedAt: null,
    });

    // Duplicate email throws SeaAuthDatabaseError('DATABASE_CONFLICT')
    await expect(
      Promise.resolve().then(() =>
        adapter.users.create({
          id: 'usr_2',
          email: 'unique@example.com',
          emailVerified: false,
          name: 'Dup',
          passwordHash: null,
          passwordUpdatedAt: null,
        })
      )
    ).rejects.toMatchObject({
      code: 'DATABASE_CONFLICT',
    });

    // Outer transaction rollback reverts uncommitted writes
    await expect(
      adapter.transaction!(async (tx) => {
        await tx.users.create({
          id: 'usr_rollback',
          email: 'rollback@example.com',
          emailVerified: false,
          name: 'Temp',
          passwordHash: null,
          passwordUpdatedAt: null,
        });
        throw new Error('forced rollback');
      })
    ).rejects.toThrow('forced rollback');

    expect(await adapter.users.findById('usr_rollback')).toBeNull();

    // Nested savepoint rollback preserves outer transaction commit
    await adapter.transaction!(async (tx) => {
      await tx.users.create({
        id: 'usr_outer',
        email: 'outer@example.com',
        emailVerified: true,
        name: 'Outer',
        passwordHash: null,
        passwordUpdatedAt: null,
      });

      await expect(
        tx.transaction!(async (innerTx) => {
          await innerTx.users.create({
            id: 'usr_inner',
            email: 'inner@example.com',
            emailVerified: false,
            name: 'Inner',
            passwordHash: null,
            passwordUpdatedAt: null,
          });
          throw new SeaAuthDatabaseError('DATABASE_QUERY_FAILED', 'inner fail');
        })
      ).rejects.toThrow('inner fail');
    });

    expect(await adapter.users.findById('usr_outer')).not.toBeNull();
    expect(await adapter.users.findById('usr_inner')).toBeNull();
  });

  it('safely parameterizes SQL injection payloads and rejects non-string filter inputs', async () => {
    const db = openMemoryDb();
    const adapter = createSqliteAdapter(db);
    await adapter.migrations.up();

    const sqliEmail = `' OR '1'='1'; DROP TABLE sea_auth_users;--`;
    await adapter.users.create({
      id: 'usr_sqli',
      email: sqliEmail,
      emailVerified: false,
      name: 'SQLi Payload',
      passwordHash: null,
      passwordUpdatedAt: null,
    });

    // Exact parameterized lookup finds only the literal string and table remains intact
    const found = await adapter.users.findByEmail(sqliEmail);
    expect(found?.id).toBe('usr_sqli');
    expect(await adapter.users.findByEmail('nonexistent@example.com')).toBeNull();

    // Non-string operator payload rejected cleanly with SeaAuthValidationError
    expect(() =>
      adapter.users.findByEmail({ $gt: '' } as unknown as string)
    ).toThrow(SeaAuthValidationError);
  });
});
