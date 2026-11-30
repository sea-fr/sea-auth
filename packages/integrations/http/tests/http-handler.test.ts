import { describe, expect, it } from 'vitest';
import {
  SeaAuth,
  createMemoryAdapter,
  definePlugin,
  type AnySeaAuthPlugin,
  type CoreDatabaseAdapter,
} from 'sea-auth';
import { createAuthHandler, extractClientIp } from '@sea-auth/http';

const TEST_SECRET = 'phase4-http-test-secret-with-plenty-of-entropy-0123456789abcdef';
const TEST_ORIGIN = 'https://app.sea-auth.test';

function createTestAuth(options?: {
  database?: CoreDatabaseAdapter;
  requireEmailVerification?: boolean;
  allowBearerToken?: boolean;
  onVerificationEmail?: (token: string) => void;
  onResetEmail?: (token: string) => void;
  plugins?: readonly AnySeaAuthPlugin[];
}) {
  const db = options?.database ?? createMemoryAdapter();
  return SeaAuth({
    secret: TEST_SECRET,
    basePath: '/api/auth',
    trustedOrigins: [TEST_ORIGIN],
    database: db,
    password: {
      argon2id: { memoryCost: 12288, timeCost: 2, parallelism: 1 },
    },
    ...(options?.allowBearerToken ? { session: { allowBearerToken: true } } : {}),
    emailAndPassword: {
      enabled: true,
      requireEmailVerification: options?.requireEmailVerification ?? false,
    },
    email: {
      ...(options?.onVerificationEmail
        ? {
            sendVerificationEmail: ({ token }) => {
              options.onVerificationEmail?.(token);
            },
          }
        : {}),
      ...(options?.onResetEmail
        ? {
            sendPasswordResetEmail: ({ token }) => {
              options.onResetEmail?.(token);
            },
          }
        : {}),
    },
    ...(options?.plugins ? { plugins: options.plugins } : {}),
  });
}

function extractCookiePair(response: Response): string {
  const setCookie = response.headers.get('set-cookie');
  expect(setCookie).toBeTruthy();
  return setCookie!.split(';')[0]!;
}

describe('@sea-auth/http — Web Standard Auth Handler', () => {
  it('executes full auth lifecycle with cookie-first defaults and OWASP security headers', async () => {
    let resetToken = '';
    const auth = createTestAuth({
      onResetEmail: (token) => {
        resetToken = token;
      },
    });
    const handler = createAuthHandler(auth);

    // 1. Health endpoint
    const healthRes = await handler(new Request(`${TEST_ORIGIN}/api/auth/health`));
    expect(healthRes.status).toBe(200);
    expect(healthRes.headers.get('cache-control')).toContain('no-store');
    expect(healthRes.headers.get('x-content-type-options')).toBe('nosniff');
    expect(healthRes.headers.get('vary')).toContain('Cookie');
    const healthBody = (await healthRes.json()) as { ok: boolean; state: string };
    expect(healthBody.ok).toBe(true);
    expect(healthBody.state).toBe('ready');

    // 2. Sign up (cookie-first: token NOT exposed in JSON body by default)
    const signUpRes = await handler(
      new Request(`${TEST_ORIGIN}/api/auth/sign-up`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: TEST_ORIGIN,
        },
        body: JSON.stringify({
          email: 'alice@sea-auth.test',
          password: 'CorrectHorseBatteryStaple!99',
          name: 'Alice',
        }),
      })
    );
    expect(signUpRes.status).toBe(201);
    const signUpBody = (await signUpRes.json()) as {
      user: { email: string; name: string };
      session: { id: string };
      token?: string;
    };
    expect(signUpBody.user.email).toBe('alice@sea-auth.test');
    expect(signUpBody.token).toBeUndefined();
    const cookie1 = extractCookiePair(signUpRes);

    // 3. Get session using cookie
    const sessionRes = await handler(
      new Request(`${TEST_ORIGIN}/api/auth/session`, {
        headers: { cookie: cookie1 },
      })
    );
    expect(sessionRes.status).toBe(200);
    const sessionBody = (await sessionRes.json()) as {
      session: { id: string } | null;
      user: { email: string } | null;
    };
    expect(sessionBody.user?.email).toBe('alice@sea-auth.test');
    expect(sessionBody.session?.id).toBe(signUpBody.session.id);

    // 4. Refresh & rotate session
    const refreshRes = await handler(
      new Request(`${TEST_ORIGIN}/api/auth/session/refresh`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: TEST_ORIGIN,
          cookie: cookie1,
        },
        body: JSON.stringify({ rotateToken: true }),
      })
    );
    expect(refreshRes.status).toBe(200);
    const refreshBody = (await refreshRes.json()) as { rotated: boolean; token?: string };
    expect(refreshBody.rotated).toBe(true);
    expect(refreshBody.token).toBeUndefined();
    const cookie2 = extractCookiePair(refreshRes);
    expect(cookie2).not.toBe(cookie1);

    // 5. Update account
    const patchRes = await handler(
      new Request(`${TEST_ORIGIN}/api/auth/account`, {
        method: 'PATCH',
        headers: {
          'content-type': 'application/json',
          origin: TEST_ORIGIN,
          cookie: cookie2,
        },
        body: JSON.stringify({ name: 'Alice Updated' }),
      })
    );
    expect(patchRes.status).toBe(200);
    const patchBody = (await patchRes.json()) as { user: { name: string } };
    expect(patchBody.user.name).toBe('Alice Updated');

    // 6. Multi-device sign-in & list/revoke sessions
    const signIn2Res = await handler(
      new Request(`${TEST_ORIGIN}/api/auth/sign-in`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: TEST_ORIGIN,
          'user-agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) Safari/605.1.15',
        },
        body: JSON.stringify({
          email: 'alice@sea-auth.test',
          password: 'CorrectHorseBatteryStaple!99',
        }),
      })
    );
    expect(signIn2Res.status).toBe(200);
    const signIn2Body = (await signIn2Res.json()) as { session: { id: string } };

    const listRes = await handler(
      new Request(`${TEST_ORIGIN}/api/auth/sessions`, {
        headers: { cookie: cookie2 },
      })
    );
    expect(listRes.status).toBe(200);
    const listBody = (await listRes.json()) as { sessions: Array<{ id: string }> };
    expect(listBody.sessions.length).toBe(2);

    const revokeOneRes = await handler(
      new Request(`${TEST_ORIGIN}/api/auth/sessions/${encodeURIComponent(signIn2Body.session.id)}`, {
        method: 'DELETE',
        headers: { origin: TEST_ORIGIN, cookie: cookie2 },
      })
    );
    expect(revokeOneRes.status).toBe(200);

    // 7. Change password -> rotates session cookie
    const changePwRes = await handler(
      new Request(`${TEST_ORIGIN}/api/auth/password/change`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: TEST_ORIGIN,
          cookie: cookie2,
        },
        body: JSON.stringify({
          currentPassword: 'CorrectHorseBatteryStaple!99',
          newPassword: 'BrandNewStrongPassword!2026',
        }),
      })
    );
    expect(changePwRes.status).toBe(200);
    const cookie3 = extractCookiePair(changePwRes);

    // 8. Forgot & reset password
    const forgotRes = await handler(
      new Request(`${TEST_ORIGIN}/api/auth/password/forgot`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: TEST_ORIGIN },
        body: JSON.stringify({ email: 'alice@sea-auth.test' }),
      })
    );
    expect(forgotRes.status).toBe(200);
    expect(resetToken.length).toBeGreaterThan(10);

    const resetRes = await handler(
      new Request(`${TEST_ORIGIN}/api/auth/password/reset`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: TEST_ORIGIN },
        body: JSON.stringify({
          token: resetToken,
          newPassword: 'ResetStrongPassword!2026',
        }),
      })
    );
    expect(resetRes.status).toBe(200);

    // Old cookie3 was revoked by password reset; sign in with new password
    const staleRes = await handler(
      new Request(`${TEST_ORIGIN}/api/auth/session`, { headers: { cookie: cookie3 } })
    );
    expect(((await staleRes.json()) as { session: unknown }).session).toBeNull();

    const freshSignIn = await handler(
      new Request(`${TEST_ORIGIN}/api/auth/sign-in`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: TEST_ORIGIN },
        body: JSON.stringify({
          email: 'alice@sea-auth.test',
          password: 'ResetStrongPassword!2026',
        }),
      })
    );
    expect(freshSignIn.status).toBe(200);
    const cookie4 = extractCookiePair(freshSignIn);

    // 9. Delete account
    const delRes = await handler(
      new Request(`${TEST_ORIGIN}/api/auth/account`, {
        method: 'DELETE',
        headers: {
          'content-type': 'application/json',
          origin: TEST_ORIGIN,
          cookie: cookie4,
        },
        body: JSON.stringify({ currentPassword: 'ResetStrongPassword!2026' }),
      })
    );
    expect(delRes.status).toBe(200);
    const delBody = (await delRes.json()) as { deleted: boolean };
    expect(delBody.deleted).toBe(true);
    expect(delRes.headers.get('set-cookie')).toContain('Max-Age=0');

    await auth.destroy();
  });

  it('enforces CSRF Origin / null Origin blocking, Content-Type validation, and maxBodyBytes', async () => {
    const auth = createTestAuth();
    const handler = createAuthHandler(auth, { maxBodyBytes: 128 });

    // Untrusted Origin blocked with 403
    const evilOriginRes = await handler(
      new Request(`${TEST_ORIGIN}/api/auth/sign-in`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: 'https://evil.attacker.test',
        },
        body: JSON.stringify({ email: 'a@b.test', password: 'Password!123456' }),
      })
    );
    expect(evilOriginRes.status).toBe(403);
    const evilBody = (await evilOriginRes.json()) as { error: { code: string } };
    expect(evilBody.error.code).toBe('SECURITY_ORIGIN_NOT_TRUSTED');

    // Origin: null (sandboxed iframe CSRF) blocked with 403
    const nullOriginRes = await handler(
      new Request(`${TEST_ORIGIN}/api/auth/sign-in`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: 'null',
        },
        body: JSON.stringify({ email: 'a@b.test', password: 'Password!123456' }),
      })
    );
    expect(nullOriginRes.status).toBe(403);

    // Non-JSON content-type rejected with 400
    const badCtRes = await handler(
      new Request(`${TEST_ORIGIN}/api/auth/sign-in`, {
        method: 'POST',
        headers: {
          'content-type': 'text/plain',
          origin: TEST_ORIGIN,
        },
        body: 'email=foo&password=bar',
      })
    );
    expect(badCtRes.status).toBe(400);

    // Oversized body rejected with 400
    const bigRes = await handler(
      new Request(`${TEST_ORIGIN}/api/auth/sign-in`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: TEST_ORIGIN,
        },
        body: JSON.stringify({ email: 'a@b.test', password: 'X'.repeat(512) }),
      })
    );
    expect(bigRes.status).toBe(400);

    await auth.destroy();
  });

  it('dispatches custom plugin routes with requireAuth enforcement and isolates IP spoofing', async () => {
    const customPlugin = definePlugin({
      id: 'demo-plugin',
      version: '1.0.0',
      routes: [
        {
          method: 'GET',
          path: '/custom/public',
          handler: () => new Response(JSON.stringify({ publicOk: true }), { status: 200 }),
        },
        {
          method: 'GET',
          path: '/custom/private',
          requireAuth: true,
          handler: (reqCtx) =>
            new Response(JSON.stringify({ privateOk: true, ip: reqCtx.ipAddress ?? null }), {
              status: 200,
            }),
        },
      ],
    });

    const auth = createTestAuth({ plugins: [customPlugin], allowBearerToken: true });
    const handler = createAuthHandler(auth, { exposeTokensInBody: true });

    const pubRes = await handler(new Request(`${TEST_ORIGIN}/api/auth/custom/public`));
    expect(pubRes.status).toBe(200);
    expect(await pubRes.json()).toEqual({ publicOk: true });

    // Protected plugin route rejects unauthenticated caller
    const unauthPrivRes = await handler(new Request(`${TEST_ORIGIN}/api/auth/custom/private`));
    expect(unauthPrivRes.status).toBe(401);

    // Sign up & access protected plugin route
    const signUpRes = await handler(
      new Request(`${TEST_ORIGIN}/api/auth/sign-up`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: TEST_ORIGIN },
        body: JSON.stringify({
          email: 'plugin@sea-auth.test',
          password: 'PluginPassword!2026',
        }),
      })
    );
    const signUpJson = (await signUpRes.json()) as { token?: string };
    expect(typeof signUpJson.token).toBe('string');

    const authPrivRes = await handler(
      new Request(`${TEST_ORIGIN}/api/auth/custom/private`, {
        headers: {
          authorization: `Bearer ${signUpJson.token!}`,
          'x-forwarded-for': '198.51.100.77',
        },
      }),
      { ipAddress: '10.0.0.5' }
    );
    expect(authPrivRes.status).toBe(200);
    // trustProxy defaults to false -> spoofed X-Forwarded-For is ignored in favor of socket IP
    expect(await authPrivRes.json()).toEqual({ privateOk: true, ip: '10.0.0.5' });

    // Direct helper check for trustProxy = true vs false
    const spoofHeaders = new Headers({ 'x-forwarded-for': '203.0.113.9, 10.0.0.1' });
    expect(extractClientIp(spoofHeaders, '127.0.0.1', false)).toBe('127.0.0.1');
    expect(extractClientIp(spoofHeaders, '127.0.0.1', true)).toBe('203.0.113.9');

    await auth.destroy();
  });
});
