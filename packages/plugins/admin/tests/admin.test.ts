import { describe, expect, it } from 'vitest';
import { SeaAuth, createMemoryAdapter } from 'sea-auth';
import { createAuthHandler } from '@sea-auth/http';
import { auditPlugin, type AuditExtension } from '@sea-auth/audit';
import { adminPlugin, type AdminExtension } from '../src/index';

const SECRET = 'phase13-admin-test-secret-must-be-at-least-32-characters-long';
const ORIGIN = 'https://app.sea-auth.dev';

describe('@sea-auth/admin — Audited User Management & Time-Bounded Impersonation', () => {
  it('enforces time-bounded impersonation claims, anti-chained-impersonation, and role privilege-escalation locks', async () => {
    const db = createMemoryAdapter();
    const auth = SeaAuth({
      secret: SECRET,
      trustedOrigins: [ORIGIN],
      database: db,
      password: { argon2id: { memoryCost: 12288, timeCost: 2, parallelism: 1 } },
      plugins: [
        adminPlugin({
          defaultImpersonationSeconds: 300,
          maxImpersonationSeconds: 900,
        }),
        auditPlugin({
          extraEvents: [
            'admin:impersonation_started',
            'admin:impersonation_stopped',
            'admin:user_banned',
            'admin:user_role_updated',
          ],
        }),
      ],
    });
    await auth.init();

    const admin = auth.getExtension<AdminExtension>('admin')!;
    const audit = auth.getExtension<AuditExtension>('audit')!;
    const handler = createAuthHandler(auth, { exposeTokensInBody: true });

    const alice = await auth.signUp({
      email: 'alice.user@sea-auth.dev',
      password: 'Alice-User-Password-99!',
      name: 'Alice Customer',
    });
    const bobAdmin = await auth.signUp({
      email: 'bob.admin@sea-auth.dev',
      password: 'Bob-Admin-Password-99!',
      name: 'Bob Support Admin',
    });
    const carolSuper = await auth.signUp({
      email: 'carol.super@sea-auth.dev',
      password: 'Carol-Super-Password-99!',
      name: 'Carol Super Admin',
    });

    await db.users.update(bobAdmin.user.id, { metadata: { role: 'admin' } });
    await db.users.update(carolSuper.user.id, { metadata: { role: 'superadmin' } });

    // 1. Privilege-escalation lock: normal user CANNOT ban anyone
    await expect(
      admin.banUser({
        actorId: alice.user.id,
        targetUserId: bobAdmin.user.id,
        reason: 'Privilege escalation attempt',
      })
    ).rejects.toThrow();

    // 2. Privilege-escalation lock: 'admin' CANNOT impersonate or ban 'superadmin' or another equal-rank admin
    await expect(
      admin.startImpersonation({
        actorId: bobAdmin.user.id,
        actorSessionId: bobAdmin.session!.id,
        targetUserId: carolSuper.user.id,
        reason: 'Trying to escalate into superadmin',
      })
    ).rejects.toThrow();

    // 3. Privilege-escalation lock: 'admin' CANNOT promote a user to 'superadmin'
    await expect(
      admin.setUserRole({
        actorId: bobAdmin.user.id,
        actorSessionId: bobAdmin.session!.id,
        targetUserId: alice.user.id,
        role: 'superadmin',
      })
    ).rejects.toThrow();

    // 4. Legitimate time-bounded impersonation: Bob (admin) -> Alice (user)
    const imp = await admin.startImpersonation({
      actorId: bobAdmin.user.id,
      actorSessionId: bobAdmin.session!.id,
      targetUserId: alice.user.id,
      reason: 'Debugging ticket #SEC-404 billing UI',
      durationSeconds: 300,
    });

    expect(imp.claims.isImpersonating).toBe(true);
    expect(imp.claims.impersonatedBy).toBe(bobAdmin.user.id);
    expect(imp.claims.impersonatorEmail).toBe('bob.admin@sea-auth.dev');
    // Non-extendable TTL: absoluteExpiresAt equals sliding expiresAt
    expect(imp.session.absoluteExpiresAt.getTime()).toBe(imp.session.expiresAt.getTime());

    // HTTP status endpoint exposes mandatory audit claims
    const statusRes = await handler(
      new Request(`${ORIGIN}/api/auth/admin/impersonate/status`, {
        headers: { cookie: imp.setCookie.split(';')[0]! },
      })
    );
    expect(statusRes.status).toBe(200);
    const statusBody = (await statusRes.json()) as {
      impersonating: boolean;
      claims: { impersonatedBy: string };
    };
    expect(statusBody.impersonating).toBe(true);
    expect(statusBody.claims.impersonatedBy).toBe(bobAdmin.user.id);

    // 5. Anti-chained impersonation: while impersonating Alice, cannot call impersonate or admin ban
    await expect(
      admin.startImpersonation({
        actorId: bobAdmin.user.id,
        actorSessionId: imp.session.id,
        targetUserId: alice.user.id,
        reason: 'Chained attempt',
      })
    ).rejects.toThrow(/impersonation/i);

    // 6. Stop impersonation
    const stopped = await admin.stopImpersonation({ sessionToken: imp.token });
    expect(stopped.stopped).toBe(true);
    expect(stopped.impersonatedBy).toBe(bobAdmin.user.id);
    expect(await auth.getSession({ sessionToken: imp.token })).toBeNull();

    // 7. Banning revokes all active sessions immediately & records audit event
    await admin.banUser({
      actorId: carolSuper.user.id,
      actorSessionId: carolSuper.session!.id,
      targetUserId: alice.user.id,
      reason: 'Abusive API scraping',
    });
    expect(await auth.getSession({ sessionToken: alice.token })).toBeNull();

    const auditEvents = await audit.query();
    expect(auditEvents.some((e) => e.event === 'admin:impersonation_started')).toBe(true);
    expect(auditEvents.some((e) => e.event === 'admin:impersonation_stopped')).toBe(true);
    expect(auditEvents.some((e) => e.event === 'admin:user_banned')).toBe(true);
    expect((await audit.verifyIntegrity()).valid).toBe(true);

    await auth.destroy();
  });
});
