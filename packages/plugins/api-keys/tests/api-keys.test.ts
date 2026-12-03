import { describe, expect, it } from 'vitest';
import { SeaAuth, createMemoryAdapter, sha256Hex } from 'sea-auth';
import { createAuthHandler } from '@sea-auth/http';
import { rbacPlugin, type RbacExtension } from '@sea-auth/rbac';
import { apiKeysPlugin, createMemoryApiKeyStore, type ApiKeysExtension } from '../src/index';

describe('Phase 12 — @sea-auth/api-keys (PATs, Service Accounts, Hashed Persistence & RBAC Scopes)', () => {
  it('issues prefixed keys once, persists only SHA-256 hashes, enforces scopes & org isolation, and revokes/rotates cleanly', async () => {
    const keyStore = createMemoryApiKeyStore();
    const auth = SeaAuth({
      appName: 'API Keys Test',
      secret: 'phase12-api-keys-secret-at-least-32-chars-long',
      trustedOrigins: ['https://app.example.com'],
      database: createMemoryAdapter(),
      plugins: [rbacPlugin(), apiKeysPlugin({ store: keyStore })],
    });

    await auth.init();
    const rbac = auth.getExtension<RbacExtension>('rbac')!;
    const keys = auth.getExtension<ApiKeysExtension>('api-keys')!;

    const owner = await auth.signUp({
      email: 'alice@example.com',
      password: 'Correct-Horse-Battery-99!',
      name: 'Alice',
    });

    const orgA = await rbac.createOrganization({ name: 'Org Alpha', ownerUserId: owner.user.id });
    const orgB = await rbac.createOrganization({ name: 'Org Beta', ownerUserId: 'usr_other_owner' });

    const created = await keys.createKey({
      name: 'CI Deploy Token',
      ownerType: 'user',
      ownerId: owner.user.id,
      organizationId: orgA.organization.id,
      prefix: 'sa_live_',
      scopes: ['projects:read', 'projects:write'],
      expiresInSeconds: 3600,
    });

    expect(created.key.startsWith('sa_live_')).toBe(true);
    expect(created.apiKey.lastFour).toBe(created.key.slice(-4));
    expect((created.apiKey as unknown as Record<string, unknown>)['keyHash']).toBeUndefined();

    // Persistence stores ONLY SHA-256 hash, never plaintext key
    const stored = await keyStore.findById(created.apiKey.id);
    expect(stored).not.toBeNull();
    expect(stored?.keyHash).toBe(sha256Hex(created.key));
    expect(JSON.stringify(stored)).not.toContain(created.key);

    // Verification succeeds for matching scopes & org
    const validRes = await keys.verifyKey({
      key: created.key,
      requiredPermissions: ['projects:read'],
      organizationId: orgA.organization.id,
    });
    expect(validRes.valid).toBe(true);

    // Cross-tenant isolation rejects use against Org B
    const crossOrgRes = await keys.verifyKey({
      key: created.key,
      organizationId: orgB.organization.id,
    });
    expect(crossOrgRes.valid).toBe(false);
    if (!crossOrgRes.valid) {
      expect(crossOrgRes.reason).toBe('organization_mismatch');
    }

    // Missing scope fails closed
    const missingScopeRes = await keys.verifyKey({
      key: created.key,
      requiredPermissions: ['billing:manage'],
    });
    expect(missingScopeRes.valid).toBe(false);
    if (!missingScopeRes.valid) {
      expect(missingScopeRes.reason).toBe('insufficient_scope');
    }

    // Key rotation revokes old key and returns a fresh plaintext key once
    const rotated = await keys.rotateKey({
      id: created.apiKey.id,
      ownerId: owner.user.id,
    });
    expect(rotated.key).not.toBe(created.key);
    expect(rotated.key.startsWith('sa_live_')).toBe(true);

    const oldAfterRotate = await keys.verifyKey({ key: created.key });
    expect(oldAfterRotate.valid).toBe(false);
    if (!oldAfterRotate.valid) {
      expect(oldAfterRotate.reason).toBe('revoked');
    }

    const newAfterRotate = await keys.verifyKey({
      key: rotated.key,
      requiredPermissions: ['projects:write'],
      organizationId: orgA.organization.id,
    });
    expect(newAfterRotate.valid).toBe(true);

    // Service Account keys evaluate scope wildcards & per-key rate limits
    const svc = await keys.createKey({
      name: 'Billing Worker',
      ownerType: 'service_account',
      ownerId: 'svc_billing',
      prefix: 'sa_svc_',
      scopes: ['invoices:*'],
      rateLimitPerMinute: 2,
    });

    expect((await keys.verifyKey({ key: svc.key, requiredPermissions: ['invoices:issue'] })).valid).toBe(
      true
    );
    expect((await keys.verifyKey({ key: svc.key, requiredPermissions: ['invoices:read'] })).valid).toBe(
      true
    );
    const rateLimited = await keys.verifyKey({ key: svc.key, requiredPermissions: ['invoices:read'] });
    expect(rateLimited.valid).toBe(false);
    if (!rateLimited.valid) {
      expect(rateLimited.reason).toBe('rate_limited');
    }

    await auth.destroy();
  });

  it('enforces authenticated session ownership on HTTP routes and RBAC least-privilege', async () => {
    const auth = SeaAuth({
      appName: 'API Keys HTTP',
      secret: 'phase12-api-keys-http-secret-at-least-32-chars',
      trustedOrigins: ['https://app.example.com'],
      database: createMemoryAdapter(),
      plugins: [rbacPlugin(), apiKeysPlugin()],
    });
    await auth.init();

    const handler = createAuthHandler(auth);
    const rbac = auth.getExtension<RbacExtension>('rbac')!;

    const aliceSignUp = await handler(
      new Request('https://app.example.com/api/auth/sign-up', {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: 'https://app.example.com' },
        body: JSON.stringify({
          email: 'alice-http@example.com',
          password: 'Correct-Horse-Battery-99!',
        }),
      })
    );
    const aliceJson = (await aliceSignUp.json()) as { user: { id: string } };
    const aliceCookie = aliceSignUp.headers.get('set-cookie')!.split(';')[0]!;

    const bobSignUp = await handler(
      new Request('https://app.example.com/api/auth/sign-up', {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: 'https://app.example.com' },
        body: JSON.stringify({
          email: 'bob-http@example.com',
          password: 'Correct-Horse-Battery-99!',
        }),
      })
    );
    const bobCookie = bobSignUp.headers.get('set-cookie')!.split(';')[0]!;

    const org = await rbac.createOrganization({ name: 'HTTP Org', ownerUserId: aliceJson.user.id });

    // Unauthenticated POST /api-keys is blocked
    const unauthRes = await handler(
      new Request('https://app.example.com/api/auth/api-keys', {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: 'https://app.example.com' },
        body: JSON.stringify({ name: 'NoAuth' }),
      })
    );
    expect(unauthRes.status).toBe(401);

    // Authenticated POST creates key and returns plaintext once
    const createRes = await handler(
      new Request('https://app.example.com/api/auth/api-keys', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: 'https://app.example.com',
          cookie: aliceCookie,
        },
        body: JSON.stringify({
          name: 'Alice Automation',
          organizationId: org.organization.id,
          scopes: ['projects:read'],
        }),
      })
    );
    expect(createRes.status).toBe(201);
    const createdPayload = (await createRes.json()) as {
      apiKey: { id: string };
      key: string;
    };
    expect(createdPayload.key).toMatch(/^sa_live_/);

    // Verify endpoint accepts X-API-Key header
    const verifyRes = await handler(
      new Request('https://app.example.com/api/auth/api-keys/verify', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: 'https://app.example.com',
          'x-api-key': createdPayload.key,
        },
        body: JSON.stringify({
          requiredPermissions: ['projects:read'],
          organizationId: org.organization.id,
        }),
      })
    );
    expect(verifyRes.status).toBe(200);

    // Bob cannot revoke Alice's API key (IDOR protection)
    const idorRes = await handler(
      new Request('https://app.example.com/api/auth/api-keys/revoke', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: 'https://app.example.com',
          cookie: bobCookie,
        },
        body: JSON.stringify({ id: createdPayload.apiKey.id }),
      })
    );
    expect(idorRes.status).toBe(403);

    await auth.destroy();
  });
});
