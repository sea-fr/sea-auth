import { describe, expect, it } from 'vitest';
import { SeaAuth, SeaAuthSecurityError, createMemoryAdapter } from 'sea-auth';
import {
  createHonoAuthHandler,
  createHonoAuthMiddleware,
  requireHonoAuth,
  type HonoContextLike,
} from '@sea-auth/hono';

const TEST_SECRET = 'phase4-hono-secret-with-plenty-of-entropy-0123456789abcdef0123';
const TEST_ORIGIN = 'https://hono.sea-auth.test';

function createHonoContext(request: Request): HonoContextLike {
  const vars = new Map<string, unknown>();
  const appendedHeaders: Array<[string, string]> = [];

  const ctx: HonoContextLike = {
    req: { raw: request },
    res: new Response('ok', { status: 200 }),
    get: ((key: string) => vars.get(key)) as HonoContextLike['get'],
    set: (key, value) => {
      vars.set(key, value);
    },
    header: (name, value) => {
      appendedHeaders.push([name, value]);
    },
    json: (data, status = 200, headers = {}) =>
      new Response(JSON.stringify(data), {
        status,
        headers: { 'content-type': 'application/json; charset=utf-8', ...headers },
      }),
    redirect: (location, status = 302) =>
      new Response(null, { status, headers: { location } }),
  };

  return ctx;
}

describe('@sea-auth/hono — Web Standard Hono Integration', () => {
  it('handles sign-up, resolves verified session in middleware, and enforces requireHonoAuth', async () => {
    const auth = SeaAuth({
      secret: TEST_SECRET,
      basePath: '/api/auth',
      trustedOrigins: [TEST_ORIGIN],
      database: createMemoryAdapter(),
      password: { argon2id: { memoryCost: 12288, timeCost: 2, parallelism: 1 } },
    });
    await auth.init();

    const authHandler = createHonoAuthHandler(auth);
    const middleware = createHonoAuthMiddleware(auth);
    const guard = requireHonoAuth();
    const redirectGuard = requireHonoAuth({ redirectTo: '/sign-in' });
    const evilGuard = requireHonoAuth({ redirectTo: 'https://evil.example/steal' });

    // 1. Sign up via Hono auth handler
    const signUpCtx = createHonoContext(
      new Request(`${TEST_ORIGIN}/api/auth/sign-up`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: TEST_ORIGIN },
        body: JSON.stringify({
          email: 'hono@sea-auth.test',
          password: 'HonoStrongPassword!2026',
        }),
      })
    );
    const signUpRes = await authHandler(signUpCtx);
    expect(signUpRes.status).toBe(201);
    const cookiePair = signUpRes.headers.get('set-cookie')!.split(';')[0]!;

    // 2. Authenticated middleware + guard passes
    const authedCtx = createHonoContext(
      new Request(`${TEST_ORIGIN}/api/me`, { headers: { cookie: cookiePair } })
    );
    let reachedRoute = false;
    await middleware(authedCtx, async () => {
      const guardRes = await guard(authedCtx, async () => {
        reachedRoute = true;
      });
      expect(guardRes).toBeUndefined();
    });
    expect(reachedRoute).toBe(true);
    expect(authedCtx.get('user')?.email).toBe('hono@sea-auth.test');
    expect(authedCtx.get('session')?.id).toBeTruthy();

    // 3. Unauthenticated request receives 401 JSON or validated 302 redirect
    const anonCtx = createHonoContext(new Request(`${TEST_ORIGIN}/api/me`));
    await middleware(anonCtx, async () => {});
    const denied = await guard(anonCtx, async () => {});
    expect(denied?.status).toBe(401);
    expect(denied?.headers.get('cache-control')).toBe('no-store');

    const redirected = await redirectGuard(anonCtx, async () => {});
    expect(redirected?.status).toBe(302);
    expect(redirected?.headers.get('location')).toBe('/sign-in');

    await expect(evilGuard(anonCtx, async () => {})).rejects.toThrow(SeaAuthSecurityError);

    await auth.destroy();
  });
});
