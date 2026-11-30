import { describe, expect, it } from 'vitest';
import { SeaAuth, SeaAuthSecurityError, createMemoryAdapter } from 'sea-auth';
import { createElysiaAuthPlugin, type ElysiaSetLike } from '@sea-auth/elysia';

const TEST_SECRET = 'phase4-elysia-secret-with-strong-entropy-0123456789abcdef01234';
const TEST_ORIGIN = 'https://elysia.sea-auth.test';

describe('@sea-auth/elysia — Web Standard Elysia Integration', () => {
  it('handles /api/auth/*, derives verified session context, and enforces beforeHandle guards', async () => {
    const auth = SeaAuth({
      secret: TEST_SECRET,
      basePath: '/api/auth',
      trustedOrigins: [TEST_ORIGIN],
      database: createMemoryAdapter(),
      password: { argon2id: { memoryCost: 12288, timeCost: 2, parallelism: 1 } },
    });
    await auth.init();

    const plugin = createElysiaAuthPlugin(auth);
    expect(plugin.basePath).toBe('/api/auth');

    // 1. Sign up via Elysia Web Standard handler
    const signUpRes = await plugin.handler({
      request: new Request(`${TEST_ORIGIN}/api/auth/sign-up`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: TEST_ORIGIN },
        body: JSON.stringify({
          email: 'elysia@sea-auth.test',
          password: 'ElysiaStrongPassword!2026',
        }),
      }),
    });
    expect(signUpRes.status).toBe(201);
    const cookiePair = signUpRes.headers.get('set-cookie')!.split(';')[0]!;

    // 2. Derive resolves session & beforeHandle allows request
    const setObj: ElysiaSetLike = { headers: {} };
    const req = new Request(`${TEST_ORIGIN}/api/me`, { headers: { cookie: cookiePair } });
    const derived = await plugin.derive({ request: req, set: setObj });
    expect(derived.user?.email).toBe('elysia@sea-auth.test');
    expect(derived.session?.id).toBeTruthy();

    const guard = plugin.requireAuth();
    expect(guard({ request: req, set: setObj, ...derived })).toBeUndefined();

    // 3. Unauthenticated request blocked with 401 or validated 302
    const anonReq = new Request(`${TEST_ORIGIN}/api/me`);
    const anonDerived = await plugin.derive({ request: anonReq, set: { headers: {} } });
    const denied = guard({ request: anonReq, set: { headers: {} }, ...anonDerived });
    expect(denied?.status).toBe(401);

    const redirectGuard = plugin.requireAuth({ redirectTo: '/sign-in' });
    const redirRes = redirectGuard({ request: anonReq, set: { headers: {} }, ...anonDerived });
    expect(redirRes?.status).toBe(302);
    expect(redirRes?.headers.get('location')).toBe('/sign-in');

    const evilGuard = plugin.requireAuth({ redirectTo: 'https://evil.example' });
    expect(() =>
      evilGuard({ request: anonReq, set: { headers: {} }, ...anonDerived })
    ).toThrow(SeaAuthSecurityError);

    await auth.destroy();
  });
});
