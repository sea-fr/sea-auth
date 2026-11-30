import { describe, expect, it } from 'vitest';
import { SeaAuth, SeaAuthSecurityError, createMemoryAdapter } from 'sea-auth';
import {
  NuxtAuthHttpError,
  NuxtAuthRedirectError,
  createNuxtAuthHandler,
  createNuxtAuthMiddleware,
  getNuxtSession,
  requireNuxtSession,
  type H3EventLike,
} from '@sea-auth/nuxt';

const TEST_SECRET = 'phase4-nuxt-secret-with-strong-entropy-0123456789abcdef0123456';
const TEST_ORIGIN = 'https://nuxt.sea-auth.test';

describe('@sea-auth/nuxt — Nitro/h3 Integration', () => {
  it('handles Nitro auth routes, resolves event.context session in middleware, and guards server APIs', async () => {
    const auth = SeaAuth({
      secret: TEST_SECRET,
      basePath: '/api/auth',
      trustedOrigins: [TEST_ORIGIN],
      database: createMemoryAdapter(),
      password: { argon2id: { memoryCost: 12288, timeCost: 2, parallelism: 1 } },
    });
    await auth.init();

    const handler = createNuxtAuthHandler(auth);
    const middleware = createNuxtAuthMiddleware(auth);

    // 1. Sign up via Web Standard h3 event
    const signUpEvent: H3EventLike = {
      context: {},
      web: {
        request: new Request(`${TEST_ORIGIN}/api/auth/sign-up`, {
          method: 'POST',
          headers: { 'content-type': 'application/json', origin: TEST_ORIGIN },
          body: JSON.stringify({
            email: 'nuxt@sea-auth.test',
            password: 'NuxtStrongPassword!2026',
          }),
        }),
      },
    };
    const signUpRes = await handler(signUpEvent);
    expect(signUpRes?.status).toBe(201);
    const cookiePair = signUpRes!.headers.get('set-cookie')!.split(';')[0]!;

    // 2. Server middleware populates event.context.seaAuth/session/user
    const authedEvent: H3EventLike = {
      context: {},
      web: {
        request: new Request(`${TEST_ORIGIN}/api/protected`, {
          headers: { cookie: cookiePair },
        }),
      },
    };
    await middleware(authedEvent);
    expect(getNuxtSession(authedEvent).user?.email).toBe('nuxt@sea-auth.test');
    const required = requireNuxtSession(authedEvent);
    expect(required.user.email).toBe('nuxt@sea-auth.test');

    // 3. Unauthenticated h3 event fails with NuxtAuthHttpError(401) or validated redirect
    const anonEvent: H3EventLike = {
      context: {},
      web: { request: new Request(`${TEST_ORIGIN}/api/protected`) },
    };
    await middleware(anonEvent);
    expect(() => requireNuxtSession(anonEvent)).toThrow(NuxtAuthHttpError);
    expect(() => requireNuxtSession(anonEvent, { redirectTo: '/sign-in' })).toThrow(
      NuxtAuthRedirectError
    );
    expect(() =>
      requireNuxtSession(anonEvent, { redirectTo: 'https://evil.example' })
    ).toThrow(SeaAuthSecurityError);

    await auth.destroy();
  });
});
