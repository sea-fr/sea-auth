import { describe, expect, expectTypeOf, it, vi } from 'vitest';
import {
  SeaAuth,
  createMemoryAdapter,
  type PublicSession,
  type PublicUser,
} from 'sea-auth';
import {
  ZeeForbiddenError,
  ZeeUnauthorizedError,
  createZeeAuthDerive,
  createZeeAuthHandler,
  createZeeAuthPlugin,
  enrichZeeUser,
  getZeeAuth,
  getZeeSession,
  getZeeUser,
  requireZeeAuth,
  requireZeeGuest,
  requireZeePermissions,
  requireZeeRoles,
  resolveZeeAuth,
  zeeAuth,
  zeeSeaAuth,
  type ZeeAppLike,
  type ZeeAuthUser,
  type ZeeContextLike,
  type ZeeDerivedAuth,
  type ZeeHookScope,
  type ZeeRedirectStatus,
} from '../src/index';

/**
 * Real-pipeline Zee HTTP framework simulator matching `@zee-js/zee`'s
 * `~zeePlugin` registration, `.derive()`, `.macro()`, `.onMapResponse()`, `onStart`/`onStop`,
 * and wildcard `/*` routing semantics.
 */
function createTestZeeApp() {
  const decorators: Record<string, unknown> = {};
  const derives: Array<(ctx: ZeeContextLike) => Promise<ZeeDerivedAuth>> = [];
  const mapResponses: Array<
    (ctx: ZeeContextLike & { readonly response?: unknown }) => Promise<Response | void> | Response | void
  > = [];
  const macros: Record<string, (arg: unknown) => { beforeHandle?: (ctx: ZeeContextLike) => Promise<Response | undefined> }> = {};
  const startHooks: Array<() => Promise<void> | void> = [];
  const stopHooks: Array<() => Promise<void> | void> = [];
  const routes: Array<{
    readonly method: string;
    readonly pattern: string;
    readonly beforeHandle: readonly ((ctx: ZeeContextLike) => Promise<Response | undefined>)[];
    readonly handler: (ctx: ZeeContextLike) => Promise<unknown> | unknown;
  }> = [];

  const app: ZeeAppLike & {
    readonly decorators: Record<string, unknown>;
    use(plugin: { readonly '~zeePlugin': true; readonly setup: (a: ZeeAppLike) => unknown }): typeof app;
    get(
      pattern: string,
      handler: (ctx: ZeeContextLike) => Promise<unknown> | unknown,
      options?: {
        readonly onBeforeHandle?:
          | ((ctx: ZeeContextLike) => Promise<Response | undefined>)
          | readonly ((ctx: ZeeContextLike) => Promise<Response | undefined>)[];
        readonly requireAuth?: boolean | Record<string, unknown>;
        readonly requireGuest?: boolean | Record<string, unknown>;
        readonly roles?: string | readonly string[];
        readonly permissions?: string | readonly string[];
      }
    ): typeof app;
    runStart(): Promise<void>;
    runStop(): Promise<void>;
    fetch(request: Request): Promise<Response>;
  } = {
    decorators,
    use(plugin) {
      expect(plugin['~zeePlugin']).toBe(true);
      plugin.setup(this);
      return this;
    },
    decorate(key, value) {
      decorators[key] = value;
      return this;
    },
    all(pattern, handler) {
      routes.push({ method: 'ALL', pattern, beforeHandle: [], handler });
      return this;
    },
    derive(fn, _options?: { readonly scope?: ZeeHookScope }) {
      derives.push(fn);
      return this;
    },
    onMapResponse(fn) {
      mapResponses.push(fn);
      return this;
    },
    macro(definitions) {
      for (const [k, v] of Object.entries(definitions)) {
        if (typeof v === 'function') {
          macros[k] = v as (arg: unknown) => {
            beforeHandle?: (ctx: ZeeContextLike) => Promise<Response | undefined>;
          };
        }
      }
      return this;
    },
    onStart(fn) {
      startHooks.push(fn);
      return this;
    },
    onStop(fn) {
      stopHooks.push(fn);
      return this;
    },
    get(pattern, handler, options) {
      const guards: Array<(ctx: ZeeContextLike) => Promise<Response | undefined>> = [];
      if (options) {
        for (const [macroName, macroFn] of Object.entries(macros)) {
          if (macroName in options) {
            const val = (options as Record<string, unknown>)[macroName];
            const expanded = macroFn(val);
            if (expanded.beforeHandle) {
              guards.push(expanded.beforeHandle);
            }
          }
        }
        if (options.onBeforeHandle) {
          if (typeof options.onBeforeHandle === 'function') {
            guards.push(options.onBeforeHandle);
          } else {
            guards.push(...options.onBeforeHandle);
          }
        }
      }
      routes.push({ method: 'GET', pattern, beforeHandle: guards, handler });
      return this;
    },
    async runStart() {
      for (const h of startHooks) await h();
    },
    async runStop() {
      for (const h of stopHooks) await h();
    },
    async fetch(request: Request): Promise<Response> {
      const url = new URL(request.url);
      let ctx: ZeeContextLike = {
        request,
        path: url.pathname,
        route: url.pathname,
        url: request.url,
        params: {},
        query: Object.fromEntries(url.searchParams.entries()),
        headers: Object.fromEntries(request.headers.entries()),
        set: {
          status: 200,
          headers: {},
          cookie: {},
        },
        redirect(location: string, status: ZeeRedirectStatus = 302): Response {
          return new Response(null, {
            status,
            headers: { location },
          });
        },
      };

      const matched = routes.find((r) => {
        if (r.method !== 'ALL' && r.method !== request.method) return false;
        if (r.pattern.endsWith('/*')) {
          const prefix = r.pattern.slice(0, -'/*'.length);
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

      for (const deriveFn of derives) {
        const derived = await deriveFn(ctx);
        ctx = { ...ctx, ...derived };
      }

      for (const guard of matched.beforeHandle) {
        const early = await guard(ctx);
        if (early instanceof Response) return early;
      }

      const rawResult = await matched.handler(ctx);
      let finalResponse: Response;
      if (rawResult instanceof Response) {
        finalResponse = rawResult;
      } else {
        finalResponse = new Response(JSON.stringify(rawResult), {
          status: ctx.set.status,
          headers: {
            'content-type': 'application/json; charset=utf-8',
            ...ctx.set.headers,
          },
        });
      }

      for (const mapFn of mapResponses) {
        const mapped = await mapFn({ ...ctx, response: finalResponse });
        if (mapped instanceof Response) {
          finalResponse = mapped;
        }
      }

      return finalResponse;
    },
  };

  return app;
}

function extractCookiePair(setCookieHeader: string | null): string {
  expect(setCookieHeader).toBeTruthy();
  return setCookieHeader!.split(';')[0]!;
}

describe('@sea-auth/zee — Zee Official Integration', () => {
  it('completes end-to-end sign-up, sign-in, derived context, route macros, RBAC guards, and sign-out', async () => {
    const adapter = createMemoryAdapter();
    const auth = SeaAuth({
      appName: 'Zee Integration Test',
      secret: 'zee-super-secret-key-at-least-32-characters-long-123!',
      trustedOrigins: ['https://zee.example.com'],
      database: adapter,
    });

    const app = createTestZeeApp();
    app.use(zeeSeaAuth(auth));

    await app.runStart();
    expect(auth.state).toBe('ready');
    expect(app.decorators['seaAuthEngine']).toBe(auth);

    // Protected route using declarative Zee macro `{ requireAuth: true }`
    app.get(
      '/api/me',
      (ctx) => ({
        user: ctx.user,
        sessionId: ctx.session?.id,
      }),
      { requireAuth: true }
    );

    // Guest-only route using macro `{ requireGuest: { redirectTo: '/home' } }`
    app.get(
      '/api/login',
      () => ({ loginPage: true }),
      { requireGuest: { redirectTo: '/home' } }
    );

    // Role-protected route using macro `{ roles: ['admin'] }`
    app.get(
      '/api/admin/stats',
      () => ({ totalUsers: 1 }),
      { roles: ['admin'] }
    );

    // Permission-protected route using macro `{ permissions: ['projects:write'] }`
    app.get(
      '/api/projects/create',
      () => ({ created: true }),
      { permissions: ['projects:write'] }
    );

    // 1. Unauthenticated request to /api/me returns 401
    const unauthRes = await app.fetch(new Request('https://zee.example.com/api/me'));
    expect(unauthRes.status).toBe(401);

    // 2. Guest route is accessible when unauthenticated
    const guestOk = await app.fetch(new Request('https://zee.example.com/api/login'));
    expect(guestOk.status).toBe(200);

    // 3. Sign up via mounted /api/auth/sign-up
    const signUpRes = await app.fetch(
      new Request('https://zee.example.com/api/auth/sign-up', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: 'https://zee.example.com',
        },
        body: JSON.stringify({
          email: 'ada@zee.example.com',
          password: 'Correct-Horse-Battery-99!',
          name: 'Ada Zee',
          metadata: {
            roles: ['editor'],
            permissions: ['projects:write'],
          },
        }),
      })
    );
    expect(signUpRes.status).toBe(201);
    const sessionCookie = extractCookiePair(signUpRes.headers.get('set-cookie'));

    // 4. Authenticated request to /api/me receives derived user (with top-level roles/permissions) & session
    const meRes = await app.fetch(
      new Request('https://zee.example.com/api/me', {
        headers: { cookie: sessionCookie },
      })
    );
    expect(meRes.status).toBe(200);
    const meBody = (await meRes.json()) as {
      user: ZeeAuthUser;
      sessionId: string;
    };
    expect(meBody.user.email).toBe('ada@zee.example.com');
    expect(meBody.user.roles).toEqual(['editor']);
    expect(meBody.user.permissions).toEqual(['projects:write']);
    expect(meBody.sessionId).toBeTruthy();

    // 5. Guest route redirects (302) when authenticated
    const guestRedirect = await app.fetch(
      new Request('https://zee.example.com/api/login', {
        headers: { cookie: sessionCookie },
      })
    );
    expect(guestRedirect.status).toBe(302);
    expect(guestRedirect.headers.get('location')).toBe('/home');

    // 6. Role guard rejects 'editor' from 'admin' route with 403
    const adminForbidden = await app.fetch(
      new Request('https://zee.example.com/api/admin/stats', {
        headers: { cookie: sessionCookie },
      })
    );
    expect(adminForbidden.status).toBe(403);

    // 7. Permission guard allows 'projects:write'
    const projectOk = await app.fetch(
      new Request('https://zee.example.com/api/projects/create', {
        headers: { cookie: sessionCookie },
      })
    );
    expect(projectOk.status).toBe(200);

    // 8. Sign out revokes session
    const signOutRes = await app.fetch(
      new Request('https://zee.example.com/api/auth/sign-out', {
        method: 'POST',
        headers: {
          cookie: sessionCookie,
          origin: 'https://zee.example.com',
        },
      })
    );
    expect(signOutRes.status).toBe(200);

    // 9. Subsequent request with old cookie returns 401
    const afterLogout = await app.fetch(
      new Request('https://zee.example.com/api/me', {
        headers: { cookie: sessionCookie },
      })
    );
    expect(afterLogout.status).toBe(401);

    await app.runStop();
    expect(auth.state).toBe('closed');
  });

  it('deduplicates session resolution per Request across derive and multiple guards', async () => {
    const adapter = createMemoryAdapter();
    const auth = SeaAuth({
      secret: 'zee-super-secret-key-at-least-32-characters-long-123!',
      trustedOrigins: ['https://zee.example.com'],
      database: adapter,
    });

    const created = await auth.signUp({
      email: 'singlepass@zee.example.com',
      password: 'Correct-Horse-Battery-99!',
      metadata: { roles: ['admin'], permissions: ['audit:read'] },
    });

    const getSessionSpy = vi.spyOn(auth, 'getSession');

    const request = new Request('https://zee.example.com/api/multi', {
      headers: {
        cookie: `${auth.config.cookie.name}=${created.token}`,
      },
    });

    const derive = createZeeAuthDerive(auth);
    const baseCtx: ZeeContextLike = {
      request,
      set: { status: 200, headers: {}, cookie: {} },
    };

    const derived = await derive(baseCtx);
    const ctx: ZeeContextLike = { ...baseCtx, ...derived };

    // Call resolveZeeAuth, requireZeeAuth, requireZeeRoles, and requireZeePermissions on the same Request
    await resolveZeeAuth(ctx, auth);
    expect(await requireZeeAuth({ auth })(ctx)).toBeUndefined();
    expect(await requireZeeRoles(['admin'], { auth })(ctx)).toBeUndefined();
    expect(await requireZeePermissions(['audit:read'], { auth })(ctx)).toBeUndefined();
    expect(getZeeUser(ctx)?.email).toBe('singlepass@zee.example.com');
    expect(getZeeSession(ctx)?.id).toBe(created.session?.id);
    expect(getZeeAuth(ctx)?.user?.id).toBe(created.user.id);

    // Database session lookup must have executed exactly once
    expect(getSessionSpy).toHaveBeenCalledTimes(1);
  });

  it('enforces CSRF Origin checks, blocks open redirects, and rejects expired sessions', async () => {
    const adapter = createMemoryAdapter();
    const auth = SeaAuth({
      secret: 'zee-super-secret-key-at-least-32-characters-long-123!',
      trustedOrigins: ['https://zee.example.com'],
      database: adapter,
    });

    const app = createTestZeeApp();
    app.use(zeeAuth(auth));

    // 1. Cross-origin POST with untrusted Origin is rejected with 403
    const csrfRes = await app.fetch(
      new Request('https://zee.example.com/api/auth/sign-up', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: 'https://evil.attacker.example',
        },
        body: JSON.stringify({
          email: 'csrf@zee.example.com',
          password: 'Correct-Horse-Battery-99!',
        }),
      })
    );
    expect(csrfRes.status).toBe(403);

    // 2. Open redirect on requireZeeAuth is blocked
    app.get('/api/unsafe-redirect', () => ({ ok: true }), {
      onBeforeHandle: requireZeeAuth({ redirectTo: 'https://evil.attacker.example/steal' }),
    });
    await expect(
      app.fetch(new Request('https://zee.example.com/api/unsafe-redirect'))
    ).rejects.toThrow(/trustedOrigins/);

    // 3. Expired session is rejected with 401
    const signedUp = await auth.signUp({
      email: 'expired@zee.example.com',
      password: 'Correct-Horse-Battery-99!',
    });
    await adapter.sessions.update(signedUp.session!.id, {
      expiresAt: new Date(Date.now() - 60_000),
    });

    app.get('/api/check-expired', () => ({ ok: true }), {
      requireAuth: true,
    });

    const expiredRes = await app.fetch(
      new Request('https://zee.example.com/api/check-expired', {
        headers: {
          cookie: `${auth.config.cookie.name}=${signedUp.token}`,
        },
      })
    );
    expect(expiredRes.status).toBe(401);
  });

  it('provides strict compile-time TypeScript inference for custom Zee user and session types', () => {
    interface CustomZeeUser extends PublicUser {
      readonly plan: 'free' | 'enterprise';
    }
    interface CustomZeeSession extends PublicSession {
      readonly region: 'ap-southeast-1' | 'eu-west-1';
    }

    const baseUser: CustomZeeUser = {
      id: 'usr_zee_1',
      email: 'typed@zee.example.com',
      emailVerified: true,
      name: 'Typed Zee',
      metadata: { roles: ['owner'], permissions: ['org:*'] },
      createdAt: new Date(),
      updatedAt: new Date(),
      plan: 'enterprise',
    };

    const enriched = enrichZeeUser<CustomZeeUser>(baseUser, null);
    expectTypeOf(enriched.plan).toEqualTypeOf<'free' | 'enterprise'>();
    expectTypeOf(enriched.roles).toEqualTypeOf<readonly string[]>();
    expectTypeOf(enriched.permissions).toEqualTypeOf<readonly string[]>();

    const auth = SeaAuth({
      secret: 'zee-super-secret-key-at-least-32-characters-long-123!',
      database: createMemoryAdapter(),
    });
    const plugin = createZeeAuthPlugin<CustomZeeUser, CustomZeeSession>(auth);
    expect(plugin['~zeePlugin']).toBe(true);
    expect(typeof createZeeAuthHandler).toBe('function');
    expect(typeof requireZeeGuest).toBe('function');
    expect(new ZeeUnauthorizedError().status).toBe(401);
    expect(new ZeeForbiddenError().status).toBe(403);
  });
});
