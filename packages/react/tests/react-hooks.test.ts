import { createElement } from 'react';
import { renderToString } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { SeaAuth, createMemoryAdapter } from 'sea-auth';
import { createAuthHandler } from '@sea-auth/http';
import { rbacPlugin, createRbac, DEFAULT_SAAS_ROLES } from '@sea-auth/rbac';
import { createAuthClient, unwrapResult } from '@sea-auth/client';
import {
  SeaAuthProvider,
  createInitialSessionSnapshot,
  normalizeOrganizationRecord,
  useOrganization,
  usePermission,
  useSeaAuth,
  useSession,
  useUser,
} from '../src/index';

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
        if (pair.endsWith('=')) {
          cookieJar = '';
        } else {
          cookieJar = pair;
        }
      }
    }
    return res;
  };
}

describe('@sea-auth/react — Provider, SSR Hydration & Hooks', () => {
  it('hydrates SSR markup via initialUser/initialSession and throws cleanly when hooks are outside provider', () => {
    const mockClient = createAuthClient({ baseURL: 'https://app.example.com' });

    function HookConsumer() {
      const sea = useSeaAuth();
      const session = useSession();
      const user = useUser();
      const org = useOrganization();
      const perm = usePermission({ permission: 'project:delete' });

      return createElement(
        'div',
        {
          'data-status': session.status,
          'data-email': user.user?.email ?? 'none',
          'data-org': org.activeOrganization?.slug ?? 'none',
          'data-allowed': String(perm.allowed),
          'data-auth': String(sea.isAuthenticated),
        },
        `${user.user?.name ?? 'Guest'}@${org.activeOrganization?.name ?? 'NoOrg'}`
      );
    }

    expect(() => renderToString(createElement(HookConsumer))).toThrow(
      /must be rendered inside <SeaAuthProvider>/i
    );

    const now = new Date().toISOString();
    const html = renderToString(
      createElement(
        SeaAuthProvider,
        {
          client: mockClient,
          autoFetch: false,
          initialUser: {
            id: 'usr_1',
            email: 'ada@example.com',
            emailVerified: true,
            name: 'Ada Lovelace',
            metadata: {},
            createdAt: now,
            updatedAt: now,
          },
          initialSession: {
            id: 'sess_1',
            userId: 'usr_1',
            expiresAt: now,
            createdAt: now,
            updatedAt: now,
          },
          initialOrganizations: [
            {
              id: 'org_1',
              name: 'Acme Labs',
              slug: 'acme-labs',
              roles: ['owner'],
              metadata: {},
            },
          ],
          children: createElement(HookConsumer),
        }
      )
    );

    expect(html).toContain('data-status="authenticated"');
    expect(html).toContain('data-email="ada@example.com"');
    expect(html).toContain('data-org="acme-labs"');
    expect(html).toContain('data-auth="true"');
    expect(html).toContain('Ada Lovelace@Acme Labs');
  });

  it('normalizes snapshots and live-signed-in client sessions cleanly across SSR snapshots', async () => {
    const rbac = createRbac({ roles: DEFAULT_SAAS_ROLES });
    const auth = SeaAuth({
      secret: 'super-secret-react-integration-key-32-chars',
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

    const signedUp = unwrapResult(
      await client.signUp({
        email: 'grace@example.com',
        password: 'CorrectHorseBattery!2026',
        name: 'Grace Hopper',
      })
    );
    expect(signedUp.user.email).toBe('grace@example.com');

    const orgRes = unwrapResult(
      await client.rbac.createOrganization({ name: 'Compiler Team', slug: 'compiler-team' })
    );
    const orgRecord = normalizeOrganizationRecord(
      (orgRes.organization as Record<string, unknown>) ?? orgRes
    );
    expect(orgRecord.slug).toBe('compiler-team');

    function LiveSummary() {
      const { user, isAuthenticated, activeOrganization } = useSeaAuth();
      return createElement(
        'p',
        null,
        `${isAuthenticated ? 'auth' : 'anon'}:${user?.email ?? ''}:${activeOrganization?.name ?? ''}`
      );
    }

    const html = renderToString(
      createElement(SeaAuthProvider, {
        client,
        autoFetch: false,
        initialOrganizations: [orgRecord],
        children: createElement(LiveSummary),
      })
    );

    expect(html).toContain('auth:grace@example.com:Compiler Team');

    const unauthSnap = createInitialSessionSnapshot(null, null);
    expect(unauthSnap.status).toBe('unauthenticated');
    expect(unauthSnap.user).toBeNull();

    await auth.destroy();
  });
});
