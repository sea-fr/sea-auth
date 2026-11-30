import { describe, expect, it } from 'vitest';
import { SeaAuth, SeaAuthSecurityError, createMemoryAdapter } from 'sea-auth';
import {
  SvelteKitAuthHttpError,
  SvelteKitAuthRedirect,
  createSvelteKitAuthEndpoint,
  createSvelteKitHandle,
  requireSvelteKitSession,
  type SvelteKitRequestEventLike,
} from '@sea-auth/sveltekit';

const TEST_SECRET = 'phase4-sveltekit-secret-with-strong-entropy-0123456789abcdef01';
const TEST_ORIGIN = 'https://svelte.sea-auth.test';

function createEvent(request: Request): SvelteKitRequestEventLike {
  return {
    request,
    url: new URL(request.url),
    locals: {},
    getClientAddress: () => '127.0.0.1',
  };
}

describe('@sea-auth/sveltekit — Handle Hook & Guard Integration', () => {
  it('mounts /api/auth/* in Handle, populates event.locals, and enforces requireSvelteKitSession', async () => {
    const auth = SeaAuth({
      secret: TEST_SECRET,
      basePath: '/api/auth',
      trustedOrigins: [TEST_ORIGIN],
      database: createMemoryAdapter(),
      password: { argon2id: { memoryCost: 12288, timeCost: 2, parallelism: 1 } },
    });
    await auth.init();

    const handle = createSvelteKitHandle(auth);

    // 1. Auth route intercepted by Handle
    const signUpEvent = createEvent(
      new Request(`${TEST_ORIGIN}/api/auth/sign-up`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: TEST_ORIGIN },
        body: JSON.stringify({
          email: 'svelte@sea-auth.test',
          password: 'SvelteStrongPassword!2026',
        }),
      })
    );
    const signUpRes = await handle({
      event: signUpEvent,
      resolve: () => new Response('unreachable', { status: 500 }),
    });
    expect(signUpRes.status).toBe(201);
    const cookiePair = signUpRes.headers.get('set-cookie')!.split(';')[0]!;

    // 2. Non-auth route populates event.locals & requireSvelteKitSession succeeds
    const pageEvent = createEvent(
      new Request(`${TEST_ORIGIN}/app`, { headers: { cookie: cookiePair } })
    );
    const pageRes = await handle({
      event: pageEvent,
      resolve: (event) => {
        const { user } = requireSvelteKitSession(event);
        return new Response(JSON.stringify({ email: user.email }), { status: 200 });
      },
    });
    expect(pageRes.status).toBe(200);
    expect(await pageRes.json()).toEqual({ email: 'svelte@sea-auth.test' });

    // 3. Unauthenticated request triggers 401 HttpError or validated 302 Redirect
    const anonEvent = createEvent(new Request(`${TEST_ORIGIN}/app`));
    await handle({
      event: anonEvent,
      resolve: (event) => {
        expect(() => requireSvelteKitSession(event)).toThrow(SvelteKitAuthHttpError);
        expect(() => requireSvelteKitSession(event, { redirectTo: '/login' })).toThrow(
          SvelteKitAuthRedirect
        );
        expect(() =>
          requireSvelteKitSession(event, { redirectTo: 'https://evil.example' })
        ).toThrow(SeaAuthSecurityError);
        return new Response('ok', { status: 200 });
      },
    });

    // 4. Dedicated +server.ts endpoint handlers also work
    const endpoint = createSvelteKitAuthEndpoint(auth);
    const healthRes = await endpoint.GET(createEvent(new Request(`${TEST_ORIGIN}/api/auth/health`)));
    expect(healthRes.status).toBe(200);

    await auth.destroy();
  });
});
