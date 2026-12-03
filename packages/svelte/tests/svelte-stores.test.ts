import { describe, expect, it } from 'vitest';
import { SeaAuth, createMemoryAdapter } from 'sea-auth';
import { createAuthHandler } from '@sea-auth/http';
import { rbacPlugin, createRbac, DEFAULT_SAAS_ROLES } from '@sea-auth/rbac';
import { createAuthClient, unwrapResult } from '@sea-auth/client';
import { createSvelteAuth } from '../src/index';

function createMemoryClientFetch(handler: (req: Request) => Promise<Response>) {
  let cookieJar = '';
  return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url =
      input instanceof Request ? input.url : new URL(String(input), 'https://app.example.com').toString();
    const headers = new Headers(init?.headers);
    if (cookieJar && !headers.has('cookie')) {
      headers.set('cookie', cookieJar);
    }
    if (!headers.has('origin')) {
      headers.set('origin', 'https://app.example.com');
    }
    const req = new Request(url, { ...init, headers });
    const res = await handler(req);
    const setCookie = res.headers.get('set-cookie');
    if (setCookie) {
      const pair = setCookie.split(';')[0];
      if (pair) {
        cookieJar = pair.endsWith('=') ? '' : pair;
      }
    }
    return res;
  };
}

describe('@sea-auth/svelte — Readable Stores, Organizations & Reactive Permissions', () => {
  it('implements Svelte Readable store protocol and updates session, user, organizations, and permissions reactively', async () => {
    const rbac = createRbac({ roles: DEFAULT_SAAS_ROLES });
    const auth = SeaAuth({
      secret: 'super-secret-svelte-integration-key-32-chars',
      trustedOrigins: ['https://app.example.com'],
      database: createMemoryAdapter(),
      plugins: [rbacPlugin({ rbac })],
    });
    await auth.init();

    const handler = createAuthHandler(auth);
    const client = createAuthClient({
      baseURL: 'https://app.example.com',
      fetch: createMemoryClientFetch(handler),
    });

    const bundle = createSvelteAuth(client, { autoFetch: false });
    const seenStatuses: string[] = [];
    const seenEmails: Array<string | null> = [];
    const seenPermissions: boolean[] = [];

    const unsubSession = bundle.session.subscribe((s) => seenStatuses.push(s.status));
    const unsubUser = bundle.user.subscribe((u) => seenEmails.push(u.user?.email ?? null));
    const permStore = bundle.createPermission({ permission: 'billing:manage' });
    const unsubPerm = permStore.subscribe((p) => seenPermissions.push(p.allowed));

    // Initial immediate emissions
    expect(seenStatuses).toEqual(['idle']);
    expect(seenEmails).toEqual([null]);
    expect(seenPermissions[0]).toBe(false);

    // Sign up via Svelte session store action
    unwrapResult(
      await bundle.session.signUp({
        email: 'svelte@example.com',
        password: 'CorrectHorseBattery!2026',
        name: 'Rich Harris',
      })
    );

    expect(bundle.session.current.isAuthenticated).toBe(true);
    expect(bundle.user.current.user?.email).toBe('svelte@example.com');

    // Create organization as owner and trigger permission evaluation
    unwrapResult(
      await bundle.organization.createOrganization({
        name: 'Seakit Studio',
        slug: 'seakit-studio',
      })
    );
    expect(bundle.organization.current.activeOrganization?.slug).toBe('seakit-studio');

    const decision = await permStore.recheck();
    expect(decision?.allowed).toBe(true);
    expect(permStore.current.allowed).toBe(true);

    // Sign out resets auth and clears organization state
    unwrapResult(await bundle.session.signOut());
    expect(bundle.session.current.status).toBe('unauthenticated');
    expect(bundle.organization.current.organizations).toEqual([]);
    expect(bundle.organization.current.activeOrganizationId).toBeNull();

    unsubSession();
    unsubUser();
    unsubPerm();
    bundle.destroy();
    await auth.destroy();
  });
});
