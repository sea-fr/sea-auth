import { describe, expect, expectTypeOf, it, vi } from 'vitest';
import {
  SeaAuth,
  createMemoryAdapter,
  type PublicSession,
  type PublicUser,
} from 'sea-auth';
import {
  ForgeAuthIdentityKey,
  ForgeForbiddenError,
  ForgeUnauthorizedError,
  SeaAuthContextKey,
  SeaAuthForgeTokens,
  SeaAuthSessionKey,
  SeaAuthUserKey,
  buildForgeAuthIdentity,
  createForgeAuthHandler,
  createForgeAuthMiddleware,
  createForgeAuthPlugin,
  createForgeContextKey,
  createForgeSeaAuthStrategy,
  forgeAuth,
  getForgeIdentity,
  getSeaAuth,
  getSeaSession,
  getSeaUser,
  mountForgeAuth,
  requireForgeAuth,
  requireForgeGuest,
  requireForgePermissions,
  requireForgeRoles,
  requireSeaAuth,
  type ForgeAuthIdentity,
  type ForgeContextKey,
  type ForgeContextLike,
  type ForgeHttpAppLike,
  type ForgeInjectionToken,
  type ForgeMiddleware,
  type ForgeRedirectStatusCode,
  type ForgeResponseHelperInit,
  type ForgeRouteHandler,
} from '../src/index';

/**
 * Minimal real-pipeline ForgeJS HTTP application simulator matching `@forge-fr/http`'s
 * symbol-backed `ContextKey` store, middleware chain, wildcard `/*path` router, and DI provider registry.
 */
function createTestForgeApp() {
  const globalMiddlewares: ForgeMiddleware[] = [];
  const providers = new Map<symbol, unknown>();
  const routes: Array<{
    readonly method: string;
    readonly pattern: string;
    readonly middlewares: readonly ForgeMiddleware[];
    readonly handler: ForgeRouteHandler;
  }> = [];

  const app: ForgeHttpAppLike & {
    readonly providers: Map<symbol, unknown>;
    get(
      pattern: string,
      handler: ForgeRouteHandler,
      options?: { readonly middleware?: readonly ForgeMiddleware[] }
    ): void;
    post(
      pattern: string,
      handler: ForgeRouteHandler,
      options?: { readonly middleware?: readonly ForgeMiddleware[] }
    ): void;
    fetch(request: Request, remoteAddress?: string): Promise<Response>;
  } = {
    providers,
    use(middleware) {
      globalMiddlewares.push(middleware);
      return this;
    },
    all(pattern, handler) {
      routes.push({ method: 'ALL', pattern, middlewares: [], handler });
      return this;
    },
    get(pattern, handler, options) {
      routes.push({
        method: 'GET',
        pattern,
        middlewares: options?.middleware ?? [],
        handler,
      });
    },
    post(pattern, handler, options) {
      routes.push({
        method: 'POST',
        pattern,
        middlewares: options?.middleware ?? [],
        handler,
      });
    },
    registerProvider(provider) {
      providers.set(provider.token.id, provider.useValue);
      return this;
    },
    async fetch(request: Request, remoteAddress = '127.0.0.1'): Promise<Response> {
      const url = new URL(request.url);
      const symbolState = new Map<symbol, unknown>();
      const stringState = new Map<string, unknown>();
      const pendingHeaders: Array<{ readonly op: 'set' | 'append'; readonly name: string; readonly value: string }> = [];

      const applyPendingHeaders = (res: Response): Response => {
        if (pendingHeaders.length === 0) return res;
        const headers = new Headers(res.headers);
        for (const item of pendingHeaders) {
          if (item.op === 'append') {
            if (item.name.toLowerCase() === 'set-cookie') {
              const current = headers.get('set-cookie');
              if (current && current.includes(item.value)) continue;
            }
            headers.append(item.name, item.value);
          } else {
            headers.set(item.name, item.value);
          }
        }
        return new Response(res.body, {
          status: res.status,
          statusText: res.statusText,
          headers,
        });
      };

      const ctx: ForgeContextLike = {
        request,
        method: request.method,
        url,
        path: url.pathname,
        headers: request.headers,
        params: {},
        query: Object.fromEntries(url.searchParams.entries()),
        requestId: 'req-forge-test-1',
        remoteAddress,
        get<T>(key: ForgeContextKey<T>): T | undefined {
          return symbolState.get(key.id) as T | undefined;
        },
        set<T>(key: ForgeContextKey<T>, value: T) {
          symbolState.set(key.id, value);
          return this;
        },
        has<T>(key: ForgeContextKey<T>): boolean {
          return symbolState.has(key.id);
        },
        delete<T>(key: ForgeContextKey<T>): boolean {
          return symbolState.delete(key.id);
        },
        getState<T = unknown>(key: string): T | undefined {
          return stringState.get(key) as T | undefined;
        },
        setState<T = unknown>(key: string, value: T) {
          stringState.set(key, value);
          return this;
        },
        appendHeader(name: string, value: string) {
          pendingHeaders.push({ op: 'append', name, value });
          return this;
        },
        setHeader(name: string, value: string) {
          pendingHeaders.push({ op: 'set', name, value });
          return this;
        },
        json(data: unknown, init?: ForgeResponseHelperInit): Response {
          const headers = new Headers(init?.headers);
          if (!headers.has('content-type')) {
            headers.set('content-type', 'application/json; charset=utf-8');
          }
          return new Response(JSON.stringify(data), {
            status: init?.status ?? 200,
            headers,
          });
        },
        redirect(location: string, statusCode: ForgeRedirectStatusCode = 302): Response {
          return new Response(null, {
            status: statusCode,
            headers: { location },
          });
        },
      };

      const matched = routes.find((r) => {
        if (r.method !== 'ALL' && r.method !== request.method) return false;
        if (r.pattern.endsWith('/*path')) {
          const prefix = r.pattern.slice(0, -'/*path'.length);
          return url.pathname.startsWith(`${prefix}/`);
        }
        return r.pattern === url.pathname;
      });

      if (!matched) {
        return new Response(
          JSON.stringify({ error: { code: 'NOT_FOUND', message: 'Route not found' } }),
          { status: 404, headers: { 'content-type': 'application/json; charset=utf-8' } }
        );
      }

      const chain = [...globalMiddlewares, ...matched.middlewares];
      let idx = 0;

      const next = async (): Promise<Response> => {
        if (idx < chain.length) {
          const mw = chain[idx++]!;
          const out = await mw(ctx, next);
          if (out instanceof Response) {
            return applyPendingHeaders(out);
          }
        }
        const handlerResult = await matched.handler(ctx);
        if (handlerResult instanceof Response) {
          return applyPendingHeaders(handlerResult);
        }
        return applyPendingHeaders(ctx.json!(handlerResult));
      };

      return next();
    },
  };

  return app;
}

function extractCookiePair(setCookieHeader: string | null): string {
  expect(setCookieHeader).toBeTruthy();
  return setCookieHeader!.split(';')[0]!;
}

describe('@sea-auth/forge-fr — ForgeJS Official Integration', () => {
  it('completes end-to-end sign-up, sign-in, session resolution, protected routes, RBAC guards, and sign-out', async () => {
    const adapter = createMemoryAdapter();
    const auth = SeaAuth({
      appName: 'ForgeJS Integration Test',
      secret: 'forgejs-super-secret-key-at-least-32-characters-long!',
      trustedOrigins: ['https://forge.example.com'],
      database: adapter,
    });

    const app = createTestForgeApp();
    const mounted = mountForgeAuth(app, auth);

    expect(mounted.basePath).toBe('/api/auth');
    expect(app.providers.get(SeaAuthForgeTokens.auth.id)).toBe(auth);

    app.get(
      '/api/me',
      (ctx) => {
        const { user, session, identity } = requireSeaAuth(ctx);
        return {
          user,
          sessionId: session.id,
          subject: identity.subject,
          roles: identity.roles,
        };
      },
      { middleware: [requireForgeAuth()] }
    );

    app.get(
      '/api/guest-only',
      () => ({ welcome: true }),
      { middleware: [requireForgeGuest({ redirectTo: '/dashboard' })] }
    );

    app.get(
      '/api/admin/audit',
      () => ({ secretAudit: 'ok' }),
      { middleware: [requireForgeRoles(['admin'])] }
    );

    app.get(
      '/api/billing/invoices',
      () => ({ invoices: ['#101'] }),
      { middleware: [requireForgePermissions(['billing:read'])] }
    );

    // 1. Unauthenticated access to protected route returns 401
    const unauthRes = await app.fetch(new Request('https://forge.example.com/api/me'));
    expect(unauthRes.status).toBe(401);
    const unauthBody = (await unauthRes.json()) as { error: { code: string } };
    expect(unauthBody.error.code).toBe('AUTH_UNAUTHORIZED');

    // 2. Guest route succeeds when unauthenticated
    const guestOkRes = await app.fetch(new Request('https://forge.example.com/api/guest-only'));
    expect(guestOkRes.status).toBe(200);

    // 3. Register a new user via mounted /api/auth/sign-up
    const signUpRes = await app.fetch(
      new Request('https://forge.example.com/api/auth/sign-up', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: 'https://forge.example.com',
        },
        body: JSON.stringify({
          email: 'ada@forge.example.com',
          password: 'Correct-Horse-Battery-99!',
          name: 'Ada Forge',
          metadata: {
            roles: ['member'],
            permissions: ['billing:read'],
            tenantId: 'org_forge_1',
          },
        }),
      })
    );
    expect(signUpRes.status).toBe(201);
    const sessionCookie = extractCookiePair(signUpRes.headers.get('set-cookie'));
    expect(signUpRes.headers.get('set-cookie')).toContain('HttpOnly');
    expect(signUpRes.headers.get('set-cookie')).toContain('SameSite=Lax');

    // 4. Access protected route with session cookie
    const meRes = await app.fetch(
      new Request('https://forge.example.com/api/me', {
        headers: { cookie: sessionCookie },
      })
    );
    expect(meRes.status).toBe(200);
    const meData = (await meRes.json()) as {
      user: PublicUser;
      sessionId: string;
      subject: string;
      roles: string[];
    };
    expect(meData.user.email).toBe('ada@forge.example.com');
    expect(meData.subject).toBe(meData.user.id);
    expect(meData.roles).toEqual(['member']);

    // 5. Guest route redirects (302) when already authenticated
    const guestRedirectRes = await app.fetch(
      new Request('https://forge.example.com/api/guest-only', {
        headers: { cookie: sessionCookie },
      })
    );
    expect(guestRedirectRes.status).toBe(302);
    expect(guestRedirectRes.headers.get('location')).toBe('/dashboard');

    // 6. Role guard returns 403 Forbidden for non-admin authenticated user
    const forbiddenRoleRes = await app.fetch(
      new Request('https://forge.example.com/api/admin/audit', {
        headers: { cookie: sessionCookie },
      })
    );
    expect(forbiddenRoleRes.status).toBe(403);

    // 7. Permission guard allows user with 'billing:read'
    const billingRes = await app.fetch(
      new Request('https://forge.example.com/api/billing/invoices', {
        headers: { cookie: sessionCookie },
      })
    );
    expect(billingRes.status).toBe(200);

    // 8. Sign out clears session cookie and revokes server session
    const signOutRes = await app.fetch(
      new Request('https://forge.example.com/api/auth/sign-out', {
        method: 'POST',
        headers: {
          cookie: sessionCookie,
          origin: 'https://forge.example.com',
        },
      })
    );
    expect(signOutRes.status).toBe(200);
    expect(signOutRes.headers.get('set-cookie')).toContain('Max-Age=0');

    // 9. Protected route rejects revoked session cookie after sign-out
    const afterLogoutRes = await app.fetch(
      new Request('https://forge.example.com/api/me', {
        headers: { cookie: sessionCookie },
      })
    );
    expect(afterLogoutRes.status).toBe(401);
  });

  it('deduplicates session resolution within a single request and supports @forge-fr/auth AuthStrategy & DI plugin', async () => {
    const adapter = createMemoryAdapter();
    const auth = SeaAuth({
      secret: 'forgejs-super-secret-key-at-least-32-characters-long!',
      trustedOrigins: ['https://forge.example.com'],
      database: adapter,
    });

    // Test kernel DI plugin lifecycle hooks
    const registeredProviders: Array<{ token: ForgeInjectionToken<unknown>; useValue: unknown }> = [];
    const plugin = createForgeAuthPlugin(auth);
    plugin.register({
      registerProvider(provider) {
        registeredProviders.push(provider);
      },
    });
    expect(registeredProviders[0]?.useValue).toBe(auth);
    await plugin.onReady?.({ registerProvider: () => undefined });
    expect(auth.state).toBe('ready');

    const created = await auth.signUp({
      email: 'grace@forge.example.com',
      password: 'Correct-Horse-Battery-99!',
      metadata: { roles: ['admin'], permissions: ['users:*'] },
    });

    const getSessionSpy = vi.spyOn(auth, 'getSession');
    const customIdentityKey = createForgeContextKey<ForgeAuthIdentity>('custom.auth.identity');

    const strategy = createForgeSeaAuthStrategy(auth, {
      identityKey: customIdentityKey,
    });
    const middleware = createForgeAuthMiddleware(auth, {
      identityKey: customIdentityKey,
    });

    const request = new Request('https://forge.example.com/api/check', {
      headers: {
        cookie: `${auth.config.cookie.name}=${created.token}`,
      },
    });
    const symbolMap = new Map<symbol, unknown>();
    const ctx: ForgeContextLike = {
      request,
      headers: request.headers,
      get<T>(key: ForgeContextKey<T>) {
        return symbolMap.get(key.id) as T | undefined;
      },
      set<T>(key: ForgeContextKey<T>, value: T) {
        symbolMap.set(key.id, value);
        return this;
      },
    };

    // Execute middleware AND strategy AND guard on the same request
    await middleware(ctx, async () => {
      const stratIdentity = await strategy.authenticate(ctx);
      expect(stratIdentity?.subject).toBe(created.user.id);
      expect(getForgeIdentity(ctx, customIdentityKey)?.roles).toEqual(['admin']);
      return new Response('ok');
    });

    // Must have called auth.getSession only once for this Request
    expect(getSessionSpy).toHaveBeenCalledTimes(1);

    await plugin.onShutdown?.({ registerProvider: () => undefined });
    expect(auth.state).toBe('closed');
  });

  it('enforces CSRF Origin checks, blocks open redirects, and rejects expired sessions', async () => {
    const adapter = createMemoryAdapter();
    const auth = SeaAuth({
      secret: 'forgejs-super-secret-key-at-least-32-characters-long!',
      trustedOrigins: ['https://forge.example.com'],
      database: adapter,
    });

    const app = createTestForgeApp();
    forgeAuth(app, auth);

    // 1. Untrusted Origin on mutating auth endpoint is rejected with 403
    const csrfBlocked = await app.fetch(
      new Request('https://forge.example.com/api/auth/sign-up', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: 'https://evil.attacker.example',
        },
        body: JSON.stringify({
          email: 'csrf@forge.example.com',
          password: 'Correct-Horse-Battery-99!',
        }),
      })
    );
    expect(csrfBlocked.status).toBe(403);

    // 2. Open redirect attempt on requireForgeAuth({ redirectTo }) throws security error
    app.get(
      '/api/evil-redirect',
      () => ({ ok: true }),
      { middleware: [requireForgeAuth({ redirectTo: 'https://evil.attacker.example/phish' })] }
    );
    await expect(
      app.fetch(new Request('https://forge.example.com/api/evil-redirect'))
    ).rejects.toThrow(/trustedOrigins/);

    // 3. Expired session is rejected with 401
    const signedUp = await auth.signUp({
      email: 'expired@forge.example.com',
      password: 'Correct-Horse-Battery-99!',
    });
    await adapter.sessions.update(signedUp.session!.id, {
      expiresAt: new Date(Date.now() - 60_000),
    });

    app.get('/api/protected-check', () => ({ ok: true }), {
      middleware: [requireForgeAuth()],
    });

    const expiredRes = await app.fetch(
      new Request('https://forge.example.com/api/protected-check', {
        headers: {
          cookie: `${auth.config.cookie.name}=${signedUp.token}`,
        },
      })
    );
    expect(expiredRes.status).toBe(401);
  });

  it('provides strict compile-time TypeScript inference for custom user and session fields', () => {
    interface CustomForgeUser extends PublicUser {
      readonly department: 'security' | 'platform';
    }
    interface CustomForgeSession extends PublicSession {
      readonly deviceTrust: 'high' | 'standard';
    }

    const sampleUser: CustomForgeUser = {
      id: 'usr_1',
      email: 'type@forge.example.com',
      emailVerified: true,
      name: 'Typed User',
      metadata: { roles: ['admin'] },
      createdAt: new Date(),
      updatedAt: new Date(),
      department: 'security',
    };
    const sampleSession: CustomForgeSession = {
      id: 'sess_1',
      userId: 'usr_1',
      expiresAt: new Date(Date.now() + 60_000),
      absoluteExpiresAt: new Date(Date.now() + 120_000),
      createdAt: new Date(),
      lastActiveAt: new Date(),
      ipAddress: '127.0.0.1',
      userAgent: 'Vitest',
      device: null,
      metadata: {},
      deviceTrust: 'high',
    };

    const identity = buildForgeAuthIdentity<CustomForgeUser, CustomForgeSession>(
      sampleUser,
      sampleSession
    );
    expectTypeOf(identity.claims.user).toEqualTypeOf<CustomForgeUser>();
    expectTypeOf(identity.claims.session).toEqualTypeOf<CustomForgeSession>();

    const dummyCtx: ForgeContextLike = {
      request: new Request('https://forge.example.com/'),
    };
    expect(getSeaAuth(dummyCtx)).toBeUndefined();
    expectTypeOf(getSeaUser<CustomForgeUser>(dummyCtx)).toEqualTypeOf<CustomForgeUser | null>();
    expectTypeOf(
      getSeaSession<CustomForgeSession>(dummyCtx)
    ).toEqualTypeOf<CustomForgeSession | null>();
    expectTypeOf(SeaAuthContextKey).toExtend<ForgeContextKey<unknown>>();
    expectTypeOf(SeaAuthUserKey).toExtend<ForgeContextKey<PublicUser | null>>();
    expectTypeOf(SeaAuthSessionKey).toExtend<ForgeContextKey<PublicSession | null>>();
    expectTypeOf(ForgeAuthIdentityKey).toExtend<ForgeContextKey<ForgeAuthIdentity>>();
    expect(typeof createForgeAuthHandler).toBe('function');
    expect(new ForgeUnauthorizedError().statusCode).toBe(401);
    expect(new ForgeForbiddenError().statusCode).toBe(403);
  });
});
