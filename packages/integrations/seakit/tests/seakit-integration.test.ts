import { describe, expect, it } from 'vitest';
import { SeaAuth, SeaAuthSecurityError, createMemoryAdapter } from 'sea-auth';
import {
  SeakitAuthHttpError,
  SeakitAuthRedirect,
  createSeaAuthEndpoint,
  createSeaAuthHandle,
  requirePermission,
  requireSession,
  type SeakitCookies,
  type SeakitHandle,
  type SeakitRequestEvent,
} from '@sea-auth/seakit';

const TEST_SECRET = 'phase4-seakit-secret-with-strong-entropy-0123456789abcdef012345';
const TEST_ORIGIN = 'https://seakit.sea-auth.test';

function createSeakitEvent(
  request: Request,
  cookieMap: Record<string, string> = {}
): SeakitRequestEvent {
  const store = new Map<string, string>(Object.entries(cookieMap));
  const cookies: SeakitCookies = {
    get: (name) => store.get(name),
    getAll: () => Array.from(store.entries()).map(([name, value]) => ({ name, value })),
    set: (name, value) => {
      store.set(name, value);
    },
    delete: (name) => {
      store.delete(name);
    },
  };

  return {
    request,
    url: new URL(request.url),
    params: {},
    route: { id: '/dashboard' },
    locals: {},
    cookies,
    fetch: globalThis.fetch,
    getClientAddress: () => '127.0.0.1',
  };
}

/** Minimal `sequence()` matching `@sea/server/kit` handle pipeline semantics. */
function sequence(...handlers: SeakitHandle[]): SeakitHandle {
  return ({ event, resolve }) => {
    const apply = (index: number, currentEvent: SeakitRequestEvent): Response | Promise<Response> => {
      const fn = handlers[index];
      if (!fn) return resolve(currentEvent);
      return fn({
        event: currentEvent,
        resolve: (nextEvent) => apply(index + 1, nextEvent),
      });
    };
    return apply(0, event);
  };
}

describe('@sea-auth/seakit — Native Seakit Integration', () => {
  it('composes cleanly with sequence(), serves /api/auth/*, and populates event.locals & guards', async () => {
    const auth = SeaAuth({
      secret: TEST_SECRET,
      basePath: '/api/auth',
      trustedOrigins: [TEST_ORIGIN],
      database: createMemoryAdapter(),
      password: {
        argon2id: { memoryCost: 12288, timeCost: 2, parallelism: 1 },
      },
    });
    await auth.init();

    const auditTrail: string[] = [];
    const downstreamHandle: SeakitHandle = async ({ event, resolve }) => {
      auditTrail.push(event.locals.user?.email ?? 'anonymous');
      return resolve(event);
    };

    const pipeline = sequence(createSeaAuthHandle(auth), downstreamHandle);

    // 1. Auth route handled directly inside hooks.server.ts
    const signUpEvent = createSeakitEvent(
      new Request(`${TEST_ORIGIN}/api/auth/sign-up`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: TEST_ORIGIN,
        },
        body: JSON.stringify({
          email: 'seakit@sea-auth.test',
          password: 'SeakitStrongPassword!2026',
          name: 'Sea Builder',
          metadata: { permissions: ['posts:write'] },
        }),
      })
    );
    const signUpRes = await pipeline({
      event: signUpEvent,
      resolve: () => new Response('should-not-reach', { status: 500 }),
    });
    expect(signUpRes.status).toBe(201);
    const setCookie = signUpRes.headers.get('set-cookie')!;
    const rawCookieValue = decodeURIComponent(setCookie.split(';')[0]!.split('=')[1]!);

    // 2. Non-auth route resolves session via event.cookies fallback (SSR subrequest)
    const ssrEvent = createSeakitEvent(
      new Request(`${TEST_ORIGIN}/dashboard`),
      { [auth.config.cookie.name]: rawCookieValue }
    );
    const ssrRes = await pipeline({
      event: ssrEvent,
      resolve: async (event) => {
        const { user } = requireSession(event);
        const permOk = await requirePermission(event, 'posts:write');
        expect('user' in permOk).toBe(true);

        // Missing permission as form action failure returns ActionFailure(403)
        const actionFail = await requirePermission(event, 'billing:admin', {
          asActionFailure: true,
        });
        expect('status' in actionFail && actionFail.status).toBe(403);

        return new Response(JSON.stringify({ email: user.email }), { status: 200 });
      },
    });
    expect(ssrRes.status).toBe(200);
    expect(await ssrRes.json()).toEqual({ email: 'seakit@sea-auth.test' });
    expect(auditTrail).toEqual(['seakit@sea-auth.test']);

    // 3. Unauthenticated SSR loader triggers SeakitAuthRedirect or SeakitAuthHttpError
    const anonEvent = createSeakitEvent(new Request(`${TEST_ORIGIN}/dashboard`));
    await pipeline({
      event: anonEvent,
      resolve: (event) => {
        expect(() => requireSession(event)).toThrow(SeakitAuthHttpError);
        try {
          requireSession(event, { redirectTo: '/sign-in' });
          expect.unreachable();
        } catch (err) {
          expect(err).toBeInstanceOf(SeakitAuthRedirect);
          expect((err as SeakitAuthRedirect).location).toBe('/sign-in');
        }
        expect(() =>
          requireSession(event, { redirectTo: 'https://evil.attacker.test' })
        ).toThrow(SeaAuthSecurityError);
        return new Response('ok', { status: 200 });
      },
    });

    // 4. Dedicated ServerRouteModule (+server.ts) endpoint works when handleAuthRoutes: false
    const endpoint = createSeaAuthEndpoint(auth);
    const healthEvent = createSeakitEvent(new Request(`${TEST_ORIGIN}/api/auth/health`));
    const healthRes = await endpoint.GET(healthEvent);
    expect(healthRes.status).toBe(200);
    expect(((await healthRes.json()) as { ok: boolean }).ok).toBe(true);

    await auth.destroy();
  });
});
