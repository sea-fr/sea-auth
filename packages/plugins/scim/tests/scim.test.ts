import { describe, expect, it } from 'vitest';
import { SeaAuth, createMemoryAdapter } from 'sea-auth';
import { createAuthHandler } from '@sea-auth/http';
import { rbacPlugin, type RbacExtension } from '@sea-auth/rbac';
import { scimPlugin, type ScimExtension } from '../src/index';

const SECRET = 'phase13-scim-test-secret-must-be-at-least-32-characters-long';
const ORIGIN = 'https://app.sea-auth.dev';

describe('@sea-auth/scim — Tenant-Isolated SCIM 2.0 Provisioning & RBAC Sync', () => {
  it('provisions & deprovisions Users and Groups into @sea-auth/rbac Teams via HTTP SCIM endpoints', async () => {
    const auth = SeaAuth({
      secret: SECRET,
      trustedOrigins: [ORIGIN],
      database: createMemoryAdapter(),
      plugins: [rbacPlugin(), scimPlugin()],
    });
    await auth.init();

    const rbac = auth.getExtension<RbacExtension>('rbac')!;
    const scim = auth.getExtension<ScimExtension>('scim')!;
    const handler = createAuthHandler(auth);

    const { organization: orgA } = await rbac.createOrganization({
      name: 'Acme Enterprise',
      ownerUserId: 'usr_owner_a',
    });

    const { token: scimToken } = await scim.createTenantToken({
      organizationId: orgA.id,
      name: 'Okta SCIM Sync',
    });

    // 1. Discovery ServiceProviderConfig
    const spcRes = await handler(new Request(`${ORIGIN}/api/auth/scim/v2/ServiceProviderConfig`));
    expect(spcRes.status).toBe(200);
    const spcJson = (await spcRes.json()) as { patch: { supported: boolean } };
    expect(spcJson.patch.supported).toBe(true);

    // 2. Provision user via POST /scim/v2/Users
    const createUserRes = await handler(
      new Request(`${ORIGIN}/api/auth/scim/v2/Users`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${scimToken}`,
          'content-type': 'application/json',
          origin: ORIGIN,
        },
        body: JSON.stringify({
          externalId: 'okta-u-100',
          userName: 'dewi@acme.co.id',
          name: { givenName: 'Dewi', familyName: 'Lestari' },
          emails: [{ value: 'dewi@acme.co.id', primary: true }],
          active: true,
        }),
      })
    );
    expect(createUserRes.status).toBe(201);
    const createdUser = (await createUserRes.json()) as { id: string; userName: string };
    expect(createdUser.userName).toBe('dewi@acme.co.id');
    expect(await rbac.engine.getMembership(orgA.id, createdUser.id)).not.toBeNull();

    // 3. Provision SCIM Group -> RBAC Team + Patch add member
    const createGroupRes = await handler(
      new Request(`${ORIGIN}/api/auth/scim/v2/Groups`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${scimToken}`,
          'content-type': 'application/json',
          origin: ORIGIN,
        },
        body: JSON.stringify({
          displayName: 'Platform Security',
          members: [{ value: createdUser.id }],
        }),
      })
    );
    expect(createGroupRes.status).toBe(201);
    const createdGroup = (await createGroupRes.json()) as {
      id: string;
      displayName: string;
      members: { value: string }[];
    };
    expect(createdGroup.displayName).toBe('Platform Security');
    expect(createdGroup.members.map((m) => m.value)).toEqual([createdUser.id]);

    // 4. Filter query GET /scim/v2/Users?filter=userName eq "dewi@acme.co.id"
    const listFiltered = await handler(
      new Request(
        `${ORIGIN}/api/auth/scim/v2/Users?filter=${encodeURIComponent('userName eq "dewi@acme.co.id"')}`,
        { headers: { authorization: `Bearer ${scimToken}` } }
      )
    );
    expect(listFiltered.status).toBe(200);
    const listBody = (await listFiltered.json()) as { totalResults: number };
    expect(listBody.totalResults).toBe(1);

    // 5. PATCH active: false deprovisions member from RBAC org
    const patchRes = await handler(
      new Request(`${ORIGIN}/api/auth/scim/v2/Users/${createdUser.id}`, {
        method: 'PATCH',
        headers: {
          authorization: `Bearer ${scimToken}`,
          'content-type': 'application/json',
          origin: ORIGIN,
        },
        body: JSON.stringify({
          Operations: [{ op: 'replace', path: 'active', value: false }],
        }),
      })
    );
    expect(patchRes.status).toBe(200);
    expect(await rbac.engine.getMembership(orgA.id, createdUser.id)).toBeNull();

    // 6. DELETE Group cleans up RBAC Team
    const delGroupRes = await handler(
      new Request(`${ORIGIN}/api/auth/scim/v2/Groups/${createdGroup.id}`, {
        method: 'DELETE',
        headers: {
          authorization: `Bearer ${scimToken}`,
          origin: ORIGIN,
        },
      })
    );
    expect(delGroupRes.status).toBe(204);
    expect(await rbac.engine.getTeam(createdGroup.id)).toBeNull();

    await auth.destroy();
  });

  it('strictly blocks cross-tenant IDOR reads/mutations and filter prototype/attribute injection', async () => {
    const auth = SeaAuth({
      secret: SECRET,
      trustedOrigins: [ORIGIN],
      database: createMemoryAdapter(),
      plugins: [rbacPlugin(), scimPlugin()],
    });
    await auth.init();

    const rbac = auth.getExtension<RbacExtension>('rbac')!;
    const scim = auth.getExtension<ScimExtension>('scim')!;
    const handler = createAuthHandler(auth);

    const { organization: orgA } = await rbac.createOrganization({
      name: 'Tenant A',
      ownerUserId: 'usr_a',
    });
    const { organization: orgB } = await rbac.createOrganization({
      name: 'Tenant B',
      ownerUserId: 'usr_b',
    });

    const { token: tokenA } = await scim.createTenantToken({
      organizationId: orgA.id,
      name: 'Token A',
    });
    const { token: tokenB } = await scim.createTenantToken({
      organizationId: orgB.id,
      name: 'Token B',
    });

    const userInA = await scim.createUser(orgA.id, {
      userName: 'victim@tenanta.example',
      active: true,
    });
    const groupInA = await scim.createGroup(orgA.id, {
      displayName: 'Alpha Core Team',
    });

    // Cross-tenant IDOR read/patch/delete using Tenant B's Bearer token MUST return 404
    const idorReadUser = await handler(
      new Request(`${ORIGIN}/api/auth/scim/v2/Users/${userInA.id}`, {
        headers: { authorization: `Bearer ${tokenB}` },
      })
    );
    expect(idorReadUser.status).toBe(404);

    const idorDeleteGroup = await handler(
      new Request(`${ORIGIN}/api/auth/scim/v2/Groups/${groupInA.id}`, {
        method: 'DELETE',
        headers: { authorization: `Bearer ${tokenB}`, origin: ORIGIN },
      })
    );
    expect(idorDeleteGroup.status).toBe(404);
    // Group A still intact!
    expect((await scim.getGroup(orgA.id, groupInA.id)).displayName).toBe('Alpha Core Team');

    // Prototype pollution / disallowed attribute filter blocked with 400
    const badFilter = await handler(
      new Request(
        `${ORIGIN}/api/auth/scim/v2/Users?filter=${encodeURIComponent('__proto__.polluted eq "1"')}`,
        { headers: { authorization: `Bearer ${tokenA}` } }
      )
    );
    expect(badFilter.status).toBe(400);

    await auth.destroy();
  });
});
