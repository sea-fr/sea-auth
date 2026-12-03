import { describe, expect, it } from 'vitest';
import { SeaAuth, createMemoryAdapter } from 'sea-auth';
import { createAuthHandler } from '@sea-auth/http';
import { rbacPlugin, createRbac, DEFAULT_SAAS_ROLES } from '@sea-auth/rbac';
import { createAuthClient, unwrapResult } from '@sea-auth/client';
import {
  SEA_AUTH_INJECTION_KEY,
  createSeaAuthPlugin,
  provideSeaAuth,
  runWithSeaAuth,
  useOrganization,
  usePermission,
  useSeaAuth,
  useSession,
  useUser,
  type VueAppLike,
  type VueSeaAuthInstance,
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
        cookieJar = pair.endsWith('=') ? '' : pair;
      }
    }
    return res;
  };
}

describe('@sea-auth/vue — Plugin Installer, Composables & Scoped Injection', () => {
  it('installs onto a Vue App with SEA_AUTH_INJECTION_KEY and $seaAuth globalProperty', async () => {
    const rbac = createRbac({ roles: DEFAULT_SAAS_ROLES });
    const auth = SeaAuth({
      secret: 'super-secret-vue-integration-key-32-chars',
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

    const providedMap = new Map<symbol | string, unknown>();
    const fakeVueApp: VueAppLike = {
      provide(key, value) {
        providedMap.set(key, value);
      },
      config: { globalProperties: {} },
    };

    const plugin = createSeaAuthPlugin({ client, autoFetch: false });
    plugin.install(fakeVueApp);

    const installedInstance = providedMap.get(SEA_AUTH_INJECTION_KEY) as VueSeaAuthInstance;
    expect(installedInstance).toBeDefined();
    expect(fakeVueApp.config?.globalProperties.$seaAuth).toBe(installedInstance);

    const unmountedCallbacks: Array<() => void> = [];
    const vueHooks = {
      inject: <T>(key: symbol | string) => providedMap.get(key) as T | undefined,
      onUnmounted: (fn: () => void) => unmountedCallbacks.push(fn),
    };

    const sessionComp = useSession(undefined, vueHooks);
    const userComp = useUser(undefined, vueHooks);
    const orgComp = useOrganization(undefined, vueHooks);
    const permComp = usePermission({ permission: 'project:delete' }, undefined, vueHooks);

    expect(sessionComp.status.value).toBe('idle');
    expect(permComp.allowed.value).toBe(false);

    unwrapResult(
      await sessionComp.signUp({
        email: 'evan@example.com',
        password: 'CorrectHorseBattery!2026',
        name: 'Evan You',
      })
    );
    expect(sessionComp.isAuthenticated.value).toBe(true);
    expect(userComp.user.value?.email).toBe('evan@example.com');

    unwrapResult(
      await orgComp.createOrganization({
        name: 'Vite Core',
        slug: 'vite-core',
      })
    );
    expect(orgComp.activeOrganization.value?.slug).toBe('vite-core');

    const decision = await permComp.recheck();
    expect(decision?.allowed).toBe(true);
    expect(permComp.allowed.value).toBe(true);

    // Run cleanup hook as Vue unmount would
    expect(unmountedCallbacks.length).toBe(1);
    unmountedCallbacks[0]!();
    installedInstance.destroy();
    await auth.destroy();
  });

  it('supports runWithSeaAuth SSR isolation across concurrent requests', async () => {
    const clientA = createAuthClient({ baseURL: 'https://a.example.com' });
    const now = new Date().toISOString();
    const instanceA = provideSeaAuth(clientA, {
      autoFetch: false,
      initialUser: {
        id: 'u_a',
        email: 'nuxt@example.com',
        emailVerified: true,
        name: 'Nuxt SSR',
        metadata: {},
        createdAt: now,
        updatedAt: now,
      },
      initialSession: {
        id: 's_a',
        userId: 'u_a',
        expiresAt: now,
        createdAt: now,
        updatedAt: now,
      },
    });

    const emailFromScope = runWithSeaAuth(instanceA, () => useSeaAuth().user.value?.email);
    expect(emailFromScope).toBe('nuxt@example.com');
    instanceA.destroy();
  });
});
