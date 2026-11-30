import { describe, expect, it } from 'vitest';
import { SeaAuth, SeaAuthSecurityError, createMemoryAdapter } from 'sea-auth';
import {
  NextAuthRedirectError,
  NextAuthUnauthorizedError,
  createNextRouteHandler,
  getServerSession,
  hasSessionCookie,
  requireServerSession,
} from '@sea-auth/nextjs';

const TEST_SECRET = 'phase4-nextjs-secret-with-strong-entropy-0123456789abcdef01234';
const TEST_ORIGIN = 'https://next.sea-auth.test';

describe('@sea-auth/nextjs — App Router & DAL Session Integration', () => {
  it('handles App Router routes, verifies real DAL sessions (async headers()), and checks optimistic cookies', async () => {
    const auth = SeaAuth({
      secret: TEST_SECRET,
      basePath: '/api/auth',
      trustedOrigins: [TEST_ORIGIN],
      database: createMemoryAdapter(),
      password: { argon2id: { memoryCost: 12288, timeCost: 2, parallelism: 1 } },
    });
    await auth.init();

    const routes = createNextRouteHandler(auth);

    // 1. App Router POST /api/auth/sign-up
    const signUpRes = await routes.POST(
      new Request(`${TEST_ORIGIN}/api/auth/sign-up`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: TEST_ORIGIN },
        body: JSON.stringify({
          email: 'next@sea-auth.test',
          password: 'NextJsStrongPassword!2026',
        }),
      })
    );
    expect(signUpRes.status).toBe(201);
    const cookiePair = signUpRes.headers.get('set-cookie')!.split(';')[0]!;

    // 2. Optimistic cookie helper for middleware.ts UX hint
    expect(hasSessionCookie(new Headers({ cookie: cookiePair }))).toBe(true);
    expect(hasSessionCookie(new Headers())).toBe(false);

    // 3. DAL verification supporting Next.js 15 async headers()
    const asyncHeaders = async () => new Headers({ cookie: cookiePair });
    const resolved = await getServerSession(auth, asyncHeaders);
    expect(resolved.user?.email).toBe('next@sea-auth.test');

    const required = await requireServerSession(auth, asyncHeaders);
    expect(required.session.id).toBe(resolved.session?.id);

    // 4. Forged/bogus cookie passes optimistic hint but FAILS DAL verification (defense-in-depth)
    const forgedHeaders = new Headers({ cookie: 'sea_auth_session=forged-token-value' });
    expect(hasSessionCookie(forgedHeaders)).toBe(true);
    await expect(requireServerSession(auth, forgedHeaders)).rejects.toThrow(
      NextAuthUnauthorizedError
    );

    // 5. Redirect guard validates target URL against open redirects
    await expect(
      requireServerSession(auth, new Headers(), { redirectTo: '/sign-in' })
    ).rejects.toThrow(NextAuthRedirectError);

    await expect(
      requireServerSession(auth, new Headers(), { redirectTo: 'https://evil.example' })
    ).rejects.toThrow(SeaAuthSecurityError);

    // 6. App Router GET /api/auth/session
    const getRes = await routes.GET(
      new Request(`${TEST_ORIGIN}/api/auth/session`, { headers: { cookie: cookiePair } })
    );
    expect(getRes.status).toBe(200);
    const body = (await getRes.json()) as { user: { email: string } };
    expect(body.user.email).toBe('next@sea-auth.test');

    await auth.destroy();
  });
});
