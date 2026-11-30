import { describe, expect, it } from 'vitest';
import { createMemoryAdapter, SeaAuth } from 'sea-auth';
import { createAuthHandler } from '@sea-auth/http';
import { createSeaAuthHandle, requirePermission, type SeakitRequestEvent } from '@sea-auth/seakit';
import {
  compileRoleRegistry,
  createMemoryRbacStore,
  createRbac,
  defineAccessControl,
  matchesPermission,
  RbacAuthorizationError,
  RbacConfigurationError,
  RbacError,
  rbacPlugin,
  sha256HexAsync,
  type RbacExtension,
} from '../src/index';

const TEST_SECRET = 'phase6-rbac-test-secret-with-strong-entropy-0987654321';
const FAST_PASSWORD_CONFIG = {
  argon2id: { memoryCost: 12288, timeCost: 2, parallelism: 1 },
} as const;

describe('Phase 6 — @sea-auth/rbac (Standalone Authorization, ABAC Policies & Multi-Tenancy)', () => {
  it('enforces permission grammar, DAG role inheritance, cycle rejection, and explicit deny precedence', async () => {
    expect(matchesPermission('*', 'project:delete')).toBe(true);
    expect(matchesPermission('project:*', 'project:update')).toBe(true);
    expect(matchesPermission('project:*', 'billing:read')).toBe(false);
    expect(() => matchesPermission('invalid-no-colon', 'project:read')).toThrow(RbacConfigurationError);

    // Circular inheritance MUST be rejected at compile time
    expect(() =>
      compileRoleRegistry({
        a: { name: 'a', inherits: ['b'], permissions: ['project:read'] },
        b: { name: 'b', inherits: ['a'], permissions: ['project:update'] },
      })
    ).toThrow(RbacConfigurationError);

    const ac = defineAccessControl({
      project: ['create', 'read', 'update', 'delete'],
      billing: ['read', 'manage'],
    } as const);

    expect(ac.isValidPermission('project:create')).toBe(true);
    expect(ac.isValidPermission('project:unknown')).toBe(false);

    const roles = ac.defineRoles({
      viewer: { rank: 10, permissions: ['project:read'] },
      editor: { rank: 50, inherits: ['viewer'], permissions: ['project:create', 'project:update'] },
      restrictedAdmin: {
        rank: 80,
        inherits: ['editor'],
        permissions: ['*'],
        deny: ['billing:manage'],
      },
    });

    const rbac = createRbac({ roles });

    // Stateless role evaluation works cleanly without any store records
    expect(await rbac.can({ userId: 'u1', roles: ['editor'], permission: 'project:read' })).toBe(true);
    expect(await rbac.can({ userId: 'u1', roles: ['editor'], permission: 'project:delete' })).toBe(false);

    // Explicit deny ALWAYS overrides wildcard '*'
    const deniedDecision = await rbac.evaluate({
      userId: 'u2',
      roles: ['restrictedAdmin'],
      permission: 'billing:manage',
    });
    expect(deniedDecision.allowed).toBe(false);
    expect(deniedDecision.reason).toBe('explicit_role_denied');

    expect(await rbac.canAll({ userId: 'u1', roles: ['editor'] }, ['project:read', 'project:update'])).toBe(true);
    expect(await rbac.canAll({ userId: 'u1', roles: ['editor'] }, ['project:read', 'billing:read'])).toBe(false);
    expect(await rbac.canAny({ userId: 'u1', roles: ['viewer'] }, ['billing:manage', 'project:read'])).toBe(true);
  });

  it('evaluates dynamic ABAC policies with explicit deny override and fail-closed error handling', async () => {
    const ac = defineAccessControl({
      document: ['read', 'update', 'delete'],
    } as const);

    const rbac = createRbac({
      roles: ac.defineRoles({
        member: { rank: 30, permissions: ['document:read'] },
        owner: { rank: 100, permissions: ['*'] },
      }),
      policies: [
        ac.definePolicy({
          id: 'owner-can-delete-own-doc',
          permissions: ['document:delete'],
          evaluate: ({ userId, resource }) =>
            resource?.ownerId === userId ? 'allow' : 'abstain',
        }),
        ac.definePolicy({
          id: 'freeze-locked-documents',
          permissions: ['document:update', 'document:delete'],
          evaluate: ({ resource }) =>
            resource?.attributes?.['locked'] === true ? 'deny' : 'abstain',
        }),
        ac.definePolicy({
          id: 'faulty-policy-trigger',
          permissions: ['document:update'],
          evaluate: ({ attributes }) => {
            if (attributes?.['triggerFault'] === true) {
              throw new Error('Downstream policy service unavailable');
            }
            return 'abstain';
          },
        }),
      ],
    });

    const { organization } = await rbac.createOrganization({ name: 'Policy Labs', ownerUserId: 'owner_1' });
    await rbac.addMember({ organizationId: organization.id, userId: 'member_1', roles: ['member'] });

    // Member cannot delete another user's doc, CAN delete their own via ABAC policy
    expect(
      await rbac.can({
        userId: 'member_1',
        organizationId: organization.id,
        permission: 'document:delete',
        resource: { id: 'doc_1', ownerId: 'someone_else', organizationId: organization.id },
      })
    ).toBe(false);

    const ownerDocDecision = await rbac.evaluate({
      userId: 'member_1',
      organizationId: organization.id,
      permission: 'document:delete',
      resource: { id: 'doc_2', ownerId: 'member_1', organizationId: organization.id },
    });
    expect(ownerDocDecision.allowed).toBe(true);
    expect(ownerDocDecision.reason).toBe('policy_allowed');
    expect(ownerDocDecision.matchedPolicy).toBe('owner-can-delete-own-doc');

    // Explicit policy DENY overrides even organization owner '*'!
    const lockedDecision = await rbac.evaluate({
      userId: 'owner_1',
      organizationId: organization.id,
      permission: 'document:delete',
      resource: {
        id: 'doc_locked',
        ownerId: 'owner_1',
        organizationId: organization.id,
        attributes: { locked: true },
      },
    });
    expect(lockedDecision.allowed).toBe(false);
    expect(lockedDecision.reason).toBe('policy_denied');

    // Policy runtime exception MUST fail closed (never fail open)
    const errorDecision = await rbac.evaluate({
      userId: 'owner_1',
      organizationId: organization.id,
      permission: 'document:update',
      attributes: { triggerFault: true },
    });
    expect(errorDecision.allowed).toBe(false);
    expect(errorDecision.reason).toBe('policy_error');
  });

  it('enforces strict multi-tenant isolation, anti-privilege-escalation rank ceilings, last-owner protection, teams, and hashed invitations', async () => {
    const store = createMemoryRbacStore();
    const rbac = createRbac({ store });

    const orgA = (await rbac.createOrganization({ name: 'Tenant Alpha', ownerUserId: 'alice' })).organization;
    const orgB = (await rbac.createOrganization({ name: 'Tenant Beta', ownerUserId: 'bob' })).organization;

    // 1. Cross-tenant isolation: Alice is owner of Org A, has ZERO rights in Org B!
    expect(await rbac.can({ userId: 'alice', organizationId: orgA.id, permission: 'billing:manage' })).toBe(true);
    expect(await rbac.can({ userId: 'alice', organizationId: orgB.id, permission: 'organization:read' })).toBe(false);

    // Cross-tenant resource mismatch is unconditionally denied even when orgA owner claims orgA context!
    await expect(
      rbac.assertCan({
        userId: 'alice',
        organizationId: orgA.id,
        permission: 'project:read',
        resource: { id: 'proj_in_beta', organizationId: orgB.id },
      })
    ).rejects.toMatchObject({ code: 'AUTHZ_TENANT_ISOLATION_VIOLATION' });

    // Omitting organizationId when resource.organizationId is present STILL enforces tenant boundary!
    expect(
      await rbac.can({
        userId: 'alice',
        permission: 'project:read',
        resource: { id: 'proj_in_beta', organizationId: orgB.id },
      })
    ).toBe(false);

    // 2. Global system role does NOT leak into tenant checks by default
    await rbac.setSystemRoles('sys_ops', ['owner']);
    expect(await rbac.can({ userId: 'sys_ops', permission: 'billing:manage' })).toBe(true);
    expect(await rbac.can({ userId: 'sys_ops', organizationId: orgB.id, permission: 'billing:manage' })).toBe(false);

    // 3. Anti-privilege-escalation: Admin (rank 80) CANNOT grant Owner (rank 100) or demote Owner!
    await rbac.addMember({ organizationId: orgA.id, userId: 'charlie', roles: ['admin'], actorId: 'alice' });
    await rbac.addMember({ organizationId: orgA.id, userId: 'dana', roles: ['member'], actorId: 'charlie' });

    await expect(
      rbac.updateMemberRoles({
        organizationId: orgA.id,
        userId: 'dana',
        roles: ['owner'],
        actorId: 'charlie',
      })
    ).rejects.toMatchObject({ code: 'AUTHZ_PRIVILEGE_ESCALATION_BLOCKED' });

    await expect(
      rbac.removeMember({
        organizationId: orgA.id,
        userId: 'alice',
        actorId: 'charlie',
      })
    ).rejects.toMatchObject({ code: 'AUTHZ_PRIVILEGE_ESCALATION_BLOCKED' });

    // 4. Last-owner lockout protection: Alice cannot remove or demote herself while sole owner
    await expect(
      rbac.updateMemberRoles({ organizationId: orgA.id, userId: 'alice', roles: ['admin'], actorId: 'alice' })
    ).rejects.toMatchObject({ code: 'AUTHZ_LAST_OWNER_PROTECTED' });
    await expect(
      rbac.removeMember({ organizationId: orgA.id, userId: 'alice', actorId: 'alice' })
    ).rejects.toMatchObject({ code: 'AUTHZ_LAST_OWNER_PROTECTED' });

    // 5. Teams strictly enforce parent organization membership & boundaries
    const engTeam = await rbac.createTeam({ organizationId: orgA.id, name: 'Engineering', actorId: 'charlie' });
    // Bob (member of Org B, NOT Org A) CANNOT be added to Org A's team!
    await expect(
      rbac.addTeamMember({
        organizationId: orgA.id,
        teamId: engTeam.id,
        userId: 'bob',
        roles: ['member'],
        actorId: 'charlie',
      })
    ).rejects.toMatchObject({ code: 'AUTHZ_TENANT_ISOLATION_VIOLATION' });

    // Dana (member of Org A) can join Engineering team with elevated team-scoped 'admin' role
    await rbac.addTeamMember({
      organizationId: orgA.id,
      teamId: engTeam.id,
      userId: 'dana',
      roles: ['admin'],
      actorId: 'charlie',
    });
    expect(
      await rbac.can({ userId: 'dana', organizationId: orgA.id, permission: 'project:delete' })
    ).toBe(false);
    expect(
      await rbac.can({ userId: 'dana', organizationId: orgA.id, teamId: engTeam.id, permission: 'project:delete' })
    ).toBe(true);
    // Cross-tenant team check fails cleanly
    const mismatchDecision = await rbac.evaluate({
      userId: 'bob',
      organizationId: orgB.id,
      teamId: engTeam.id,
      permission: 'project:read',
    });
    expect(mismatchDecision.allowed).toBe(false);
    expect(mismatchDecision.reason).toBe('team_tenant_mismatch');

    // 6. Hashed single-use organization invitations
    const { token } = await rbac.createInvitation({
      organizationId: orgA.id,
      email: 'eve@example.com',
      roles: ['member'],
      invitedByUserId: 'charlie',
    });
    // Raw token is NEVER stored directly
    expect(await store.findInvitationByTokenHash(token)).toBeNull();
    expect(await store.findInvitationByTokenHash(await sha256HexAsync(token))).not.toBeNull();

    // Wrong email cannot hijack invitation
    await expect(
      rbac.acceptInvitation({ token, userId: 'mallory', userEmail: 'mallory@example.com' })
    ).rejects.toBeInstanceOf(RbacAuthorizationError);

    // Matching email accepts once and becomes member
    const accepted = await rbac.acceptInvitation({ token, userId: 'eve', userEmail: 'Eve@Example.com' });
    expect(accepted.roles).toEqual(['member']);

    // Replay of consumed invitation fails
    await expect(
      rbac.acceptInvitation({ token, userId: 'eve', userEmail: 'eve@example.com' })
    ).rejects.toBeInstanceOf(RbacError);
  });

  it('integrates cleanly as a Sea Auth plugin over HTTP and with @sea-auth/seakit requirePermission()', async () => {
    const rbac = createRbac();
    const auth = SeaAuth({
      secret: TEST_SECRET,
      database: createMemoryAdapter(),
      trustedOrigins: ['https://app.example.com'],
      password: FAST_PASSWORD_CONFIG,
      plugins: [rbacPlugin({ rbac })],
    });
    await auth.init();

    const handler = createAuthHandler(auth);
    const rbacExt = auth.getExtension<RbacExtension>('rbac')!;
    expect(rbacExt.engine).toBe(rbac);

    const alice = await auth.signUp({ email: 'alice@example.com', password: 'StrongPassword!123', name: 'Alice' });
    const bob = await auth.signUp({ email: 'bob@example.com', password: 'StrongPassword!123', name: 'Bob' });
    const aliceCookie = alice.setCookie!.split(';')[0]!;
    const bobCookie = bob.setCookie!.split(';')[0]!;

    // 1. Unauthenticated request to /api/auth/rbac/organizations -> 401
    const unauthRes = await handler(new Request('https://app.example.com/api/auth/rbac/organizations'));
    expect(unauthRes.status).toBe(401);

    // 2. Alice creates an organization over HTTP (ownerUserId derived strictly from session)
    const createOrgRes = await handler(
      new Request('https://app.example.com/api/auth/rbac/organizations', {
        method: 'POST',
        headers: { 'content-type': 'application/json', cookie: aliceCookie },
        body: JSON.stringify({ name: 'Sea Labs', ownerUserId: 'spoofed-id' }),
      })
    );
    expect(createOrgRes.status).toBe(201);
    const createdOrg = (await createOrgRes.json()) as {
      organization: { id: string };
      ownerMembership: { userId: string };
    };
    expect(createdOrg.ownerMembership.userId).toBe(alice.user.id);

    // 3. Alice adds Bob as viewer via HTTP
    const addMemberRes = await handler(
      new Request('https://app.example.com/api/auth/rbac/organizations/members', {
        method: 'POST',
        headers: { 'content-type': 'application/json', cookie: aliceCookie },
        body: JSON.stringify({
          organizationId: createdOrg.organization.id,
          userId: bob.user.id,
          roles: ['viewer'],
        }),
      })
    );
    expect(addMemberRes.status).toBe(201);

    // 4. Bob tries to escalate himself to owner via HTTP -> 403 Forbidden!
    const escalateRes = await handler(
      new Request('https://app.example.com/api/auth/rbac/organizations/members', {
        method: 'POST',
        headers: { 'content-type': 'application/json', cookie: bobCookie },
        body: JSON.stringify({
          organizationId: createdOrg.organization.id,
          userId: bob.user.id,
          roles: ['owner'],
        }),
      })
    );
    expect(escalateRes.status).toBe(403);

    // 5. Permission check endpoint evaluates strictly against verified session user
    const checkRes = await handler(
      new Request('https://app.example.com/api/auth/rbac/check', {
        method: 'POST',
        headers: { 'content-type': 'application/json', cookie: bobCookie },
        body: JSON.stringify({
          organizationId: createdOrg.organization.id,
          permission: 'project:read',
        }),
      })
    );
    expect(checkRes.status).toBe(200);
    const checkBody = (await checkRes.json()) as { decision: { allowed: boolean } };
    expect(checkBody.decision.allowed).toBe(true);

    // 6. Native @sea-auth/seakit requirePermission() bridge
    const handle = createSeaAuthHandle(auth);
    const makeSeakitEvent = (cookieHeader: string): SeakitRequestEvent => ({
      request: new Request('https://app.example.com/dashboard', { headers: { cookie: cookieHeader } }),
      url: new URL('https://app.example.com/dashboard'),
      params: {},
      route: { id: '/dashboard' },
      locals: {},
      cookies: {
        get: () => undefined,
        getAll: () => [],
        set: () => {},
        delete: () => {},
      },
      fetch: globalThis.fetch,
      getClientAddress: () => '127.0.0.1',
    });

    const checker = rbac.toSeakitChecker({ organizationId: createdOrg.organization.id });

    // Alice (owner) passes billing:manage in Seakit loader
    const aliceEvent = makeSeakitEvent(aliceCookie);
    await handle({
      event: aliceEvent,
      resolve: async (ev) => {
        const verified = await requirePermission(ev, 'billing:manage', { check: checker });
        expect('user' in verified && verified.user.id).toBe(alice.user.id);
        return new Response('ok');
      },
    });

    // Bob (viewer) is blocked with 403 action failure in Seakit form action
    const bobEvent = makeSeakitEvent(bobCookie);
    await handle({
      event: bobEvent,
      resolve: async (ev) => {
        const res = await requirePermission(ev, 'billing:manage', {
          check: checker,
          asActionFailure: true,
        });
        expect('status' in res && res.status).toBe(403);
        return new Response('denied', { status: 403 });
      },
    });

    await auth.destroy();
  });
});
