import { describe, expect, it } from 'vitest';
import { SeaAuth, createMemoryAdapter } from 'sea-auth';
import { createAuthHandler } from '@sea-auth/http';
import { rbacPlugin } from '@sea-auth/rbac';
import {
  SeaAuthClientError,
  createAuthClient,
  createClientPlugin,
  isSeaAuthClientError,
  normalizeBasePath,
  normalizeBaseUrl,
  unwrapResult,
} from '../src/index';

const TEST_SECRET = 'phase7-client-sdk-super-secret-key-at-least-32-chars!!';
const ORIGIN = 'https://app.seaauth.test';

/**
 * In-memory Cookie-Jar Fetch adapter wired directly to `@sea-auth/http` `createAuthHandler`.
 * Simulates real browser cookie storage (`credentials: 'include'`) and Origin headers without mocks.
 */
function createCookieJarFetch(handler: (request: Request) => Promise<Response>) {
  const jar = new Map<string, string>();
  const recordedRequests: Array<{ url: string; method: string; headers: Headers; credentials?: RequestCredentials }> = [];

  const applySetCookies = (response: Response): void => {
    const getSetCookie = (response.headers as unknown as { getSetCookie?: () => string[] }).getSetCookie;
    const rawCookies =
      typeof getSetCookie === 'function'
        ? getSetCookie.call(response.headers)
        : response.headers.get('set-cookie')
          ? [response.headers.get('set-cookie')!]
          : [];

    for (const cookieStr of rawCookies) {
      const firstPart = cookieStr.split(';')[0] ?? '';
      const eqIdx = firstPart.indexOf('=');
      if (eqIdx <= 0) continue;
      const name = firstPart.slice(0, eqIdx).trim();
      const value = firstPart.slice(eqIdx + 1).trim();
      if (value === '' || /max-age=0/i.test(cookieStr)) {
        jar.delete(name);
      } else {
        jar.set(name, value);
      }
    }
  };

  const fetchImpl: typeof fetch = async (input, init) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const headers = new Headers(init?.headers);
    if (!headers.has('origin')) {
      headers.set('origin', ORIGIN);
    }
    if (init?.credentials === 'include' && jar.size > 0 && !headers.has('cookie')) {
      const cookieHeader = Array.from(jar.entries())
        .map(([k, v]) => `${k}=${v}`)
        .join('; ');
      headers.set('cookie', cookieHeader);
    }

    recordedRequests.push({
      url,
      method: (init?.method ?? 'GET').toUpperCase(),
      headers: new Headers(headers),
      ...(init?.credentials !== undefined ? { credentials: init.credentials } : {}),
    });

    const req = new Request(url, {
      method: init?.method ?? 'GET',
      headers,
      ...(init?.body !== undefined && init?.body !== null ? { body: init.body } : {}),
    });

    const res = await handler(req);
    applySetCookies(res);
    return res;
  };

  return { fetchImpl, jar, recordedRequests };
}

describe('Phase 7 — @sea-auth/client (Typed, Cookie-First, SSR-Safe Fetch SDK)', () => {
  it('validates baseURL and basePath against unsafe schemes and traversal', () => {
    expect(normalizeBaseUrl('https://auth.example.com/')).toBe('https://auth.example.com');
    expect(normalizeBaseUrl('')).toBe('');
    expect(normalizeBasePath('/api/auth/')).toBe('/api/auth');
    expect(normalizeBasePath('/')).toBe('');

    expect(() => normalizeBaseUrl('javascript:alert(1)')).toThrow(SeaAuthClientError);
    expect(() => normalizeBaseUrl('data:text/html,evil')).toThrow(SeaAuthClientError);
    expect(() => normalizeBasePath('/api/../admin')).toThrow(SeaAuthClientError);
  });

  it('completes full cookie-first auth lifecycle, reactive session store, RBAC plugin, and custom client plugin against live SeaAuth HTTP handler', async () => {
    const auth = SeaAuth({
      secret: TEST_SECRET,
      basePath: '/api/auth',
      trustedOrigins: [ORIGIN],
      database: createMemoryAdapter(),
      password: {
        argon2id: { memoryCost: 12288, timeCost: 2, parallelism: 1 },
      },
      plugins: [rbacPlugin()],
    });
    await auth.init();

    const handler = createAuthHandler(auth);
    const { fetchImpl, jar, recordedRequests } = createCookieJarFetch(handler);

    const customPingPlugin = createClientPlugin({
      id: 'diagnostics',
      create: (transport) => ({
        pingHealth: () => transport.request<{ readonly ok: boolean; readonly version: string }>('GET', '/health'),
      }),
    });

    const client = createAuthClient({
      baseURL: ORIGIN,
      basePath: '/api/auth',
      fetch: fetchImpl,
      plugins: [customPingPlugin],
    });

    const snapshots: string[] = [];
    const unsubscribe = client.session.subscribe((snap) => {
      snapshots.push(`${snap.status}:${snap.user?.email ?? 'none'}`);
    });

    // 1. Health & custom client plugin
    const health = unwrapResult(await client.health());
    expect(health.ok).toBe(true);
    const pluginHealth = unwrapResult(await client.ext.diagnostics.pingHealth());
    expect(pluginHealth.ok).toBe(true);

    // 2. Sign up -> sets HttpOnly cookie in jar & updates reactive store
    const signedUp = unwrapResult(
      await client.signUp({
        email: 'ada@seaauth.test',
        password: 'CorrectHorseBatteryStaple!2026',
        name: 'Ada Lovelace',
      })
    );
    expect(signedUp.user.email).toBe('ada@seaauth.test');
    expect(jar.size).toBe(1);
    expect(client.session.getSnapshot().status).toBe('authenticated');
    expect(client.session.getSnapshot().user?.name).toBe('Ada Lovelace');

    // Verify cookie-first defaults & CSRF signal header
    const signUpReq = recordedRequests.find((r) => r.url.endsWith('/api/auth/sign-up'));
    expect(signUpReq?.credentials).toBe('include');
    expect(signUpReq?.headers.get('x-requested-with')).toBe('SeaAuthClient');

    // 3. Get session & list sessions
    const sess = unwrapResult(await client.getSession());
    expect(sess.user?.email).toBe('ada@seaauth.test');
    const sessions = unwrapResult(await client.listSessions());
    expect(sessions.sessions.length).toBe(1);

    // 4. Update account profile & refresh session
    const updated = unwrapResult(await client.updateAccount({ name: 'Ada Byron' }));
    expect(updated.user.name).toBe('Ada Byron');
    expect(client.session.getSnapshot().user?.name).toBe('Ada Byron');

    const refreshed = unwrapResult(await client.refreshSession({ rotateToken: true }));
    expect(refreshed.rotated).toBe(true);

    // 5. RBAC plugin over HTTP via typed client.rbac
    const createdOrg = unwrapResult(
      await client.rbac.createOrganization({ name: 'Analytical Engine Labs' })
    );
    const orgId = (createdOrg['organization'] as { id: string }).id;
    expect(orgId).toBeTruthy();

    const checkRes = unwrapResult(
      await client.rbac.check({
        permission: 'project:delete',
        organizationId: orgId,
      })
    );
    expect((checkRes.decision as { allowed: boolean }).allowed).toBe(true);

    // 6. OAuth safe URL builder encodes provider & query
    const oauthUrl = client.oauth.getAuthorizationUrl('google', { redirectTo: '/dashboard?tab=1' });
    expect(oauthUrl).toBe(
      `${ORIGIN}/api/auth/oauth/google/authorize?redirectTo=%2Fdashboard%3Ftab%3D1`
    );

    // 7. Sign out clears cookie & updates reactive session snapshot
    client.setBearerToken('ephemeral-memory-token');
    expect(client.getBearerToken()).toBe('ephemeral-memory-token');
    const signedOut = unwrapResult(await client.signOut());
    expect(signedOut.revoked).toBe(true);
    expect(client.getBearerToken()).toBeNull();
    expect(jar.size).toBe(0);
    expect(client.session.getSnapshot().status).toBe('unauthenticated');
    expect(snapshots).toContain('authenticated:ada@seaauth.test');
    expect(snapshots[snapshots.length - 1]).toBe('unauthenticated:none');

    unsubscribe();

    // 8. Sign back in & verify SSR header factory forwarding works without jar
    const signedIn = unwrapResult(
      await client.signIn({
        email: 'ada@seaauth.test',
        password: 'CorrectHorseBatteryStaple!2026',
      })
    );
    expect(signedIn.user.email).toBe('ada@seaauth.test');

    const forwardedCookie = Array.from(jar.entries())
      .map(([k, v]) => `${k}=${v}`)
      .join('; ');

    const ssrClient = createAuthClient({
      baseURL: ORIGIN,
      fetch: (url, init) => {
        const req = new Request(String(url), init);
        return handler(req);
      },
      headers: async () => ({
        cookie: forwardedCookie,
        origin: ORIGIN,
      }),
    });

    const ssrSession = unwrapResult(await ssrClient.getSession());
    expect(ssrSession.user?.email).toBe('ada@seaauth.test');

    await auth.destroy();
  });

  it('returns structured SeaAuthClientError, supports throwOnError mode, and handles timeouts safely', async () => {
    const failingClient = createAuthClient({
      baseURL: ORIGIN,
      fetch: async () =>
        new Response(
          JSON.stringify({
            error: { code: 'AUTH_INVALID_CREDENTIALS', message: 'Invalid email or password.' },
          }),
          { status: 401, headers: { 'content-type': 'application/json' } }
        ),
    });

    const res = await failingClient.signIn({ email: 'a@b.test', password: 'wrong' });
    expect(res.data).toBeNull();
    expect(isSeaAuthClientError(res.error)).toBe(true);
    expect(res.error?.code).toBe('AUTH_INVALID_CREDENTIALS');
    expect(res.error?.status).toBe(401);
    expect(res.error?.retryable).toBe(false);

    // throwOnError override per call
    await expect(
      failingClient.signIn({ email: 'a@b.test', password: 'wrong' }, { throwOnError: true })
    ).rejects.toThrow(SeaAuthClientError);

    // Timeout handling
    const slowClient = createAuthClient({
      baseURL: ORIGIN,
      timeoutMs: 25,
      fetch: async (_url, init) =>
        await new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => reject(new Error('Aborted')));
        }),
    });

    const timedOut = await slowClient.health();
    expect(timedOut.data).toBeNull();
    expect(timedOut.error?.code).toBe('CLIENT_REQUEST_TIMEOUT');
    expect(timedOut.error?.retryable).toBe(true);
  });
});
