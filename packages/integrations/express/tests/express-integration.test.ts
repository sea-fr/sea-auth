import type { AddressInfo } from 'node:net';
import express from 'express';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { SeaAuth, createMemoryAdapter } from 'sea-auth';
import {
  createExpressAuthHandler,
  createExpressAuthMiddleware,
  requireExpressAuth,
  type ExpressRequestLike,
} from '@sea-auth/express';

const TEST_SECRET = 'phase4-express-live-secret-with-strong-entropy-9876543210abcdef';

describe('@sea-auth/express — Live Express HTTP Server Integration', () => {
  let baseUrl = '';
  let closeServer: () => Promise<void>;
  let auth: ReturnType<typeof SeaAuth>;

  beforeAll(async () => {
    const app = express();
    // Pre-mount express.json() to prove Sea Auth handles pre-parsed bodies without hanging streams
    app.use(express.json());

    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });

    const address = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${address.port}`;

    auth = SeaAuth({
      secret: TEST_SECRET,
      basePath: '/api/auth',
      trustedOrigins: [baseUrl],
      database: createMemoryAdapter(),
      password: {
        argon2id: { memoryCost: 12288, timeCost: 2, parallelism: 1 },
      },
    });
    await auth.init();

    app.use(createExpressAuthMiddleware(auth));
    app.all('/api/auth/*', createExpressAuthHandler(auth));
    app.all('/api/auth', createExpressAuthHandler(auth));

    app.get('/api/profile', requireExpressAuth(), (req: express.Request, res: express.Response) => {
      const seaReq = req as ExpressRequestLike;
      res.json({
        userEmail: seaReq.seaAuth?.user?.email ?? null,
        sessionId: seaReq.seaAuth?.session?.id ?? null,
      });
    });

    app.get('/dashboard', requireExpressAuth({ redirectTo: '/login' }), (_req: express.Request, res: express.Response) => {
      res.json({ ok: true });
    });

    app.get(
      '/unsafe-redirect',
      requireExpressAuth({ redirectTo: 'https://evil.attacker.test/phish' }),
      (_req: express.Request, res: express.Response) => {
        res.json({ ok: true });
      }
    );

    closeServer = async () => {
      await new Promise<void>((resolve, reject) => {
        server.close((err?: Error) => (err ? reject(err) : resolve()));
      });
      await auth.destroy();
    };
  });

  afterAll(async () => {
    if (closeServer) {
      await closeServer();
    }
  });

  it('completes live HTTP sign-up, authenticated route access, sign-out, and route guards', async () => {
    // 1. Unauthenticated access to protected JSON route returns 401
    const unauthRes = await fetch(`${baseUrl}/api/profile`);
    expect(unauthRes.status).toBe(401);
    expect(unauthRes.headers.get('cache-control')).toContain('no-store');

    // 2. Unauthenticated browser redirect returns safe 302
    const redirectRes = await fetch(`${baseUrl}/dashboard`, { redirect: 'manual' });
    expect(redirectRes.status).toBe(302);
    expect(redirectRes.headers.get('location')).toBe('/login');

    // 3. Open-redirect attempt is neutralized by validateRedirectUrl -> falls back safely or errors
    const evilRedirectRes = await fetch(`${baseUrl}/unsafe-redirect`, { redirect: 'manual' });
    expect(evilRedirectRes.status).toBeGreaterThanOrEqual(400);

    // 4. Live sign-up over HTTP with express.json() active
    const signUpRes = await fetch(`${baseUrl}/api/auth/sign-up`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: baseUrl,
      },
      body: JSON.stringify({
        email: 'express@sea-auth.test',
        password: 'ExpressStrongPassword!2026',
        name: 'Express User',
      }),
    });
    expect(signUpRes.status).toBe(201);
    const setCookie = signUpRes.headers.get('set-cookie');
    expect(setCookie).toBeTruthy();
    const cookiePair = setCookie!.split(';')[0]!;

    // 5. Access protected Express route with real Cookie header
    const profileRes = await fetch(`${baseUrl}/api/profile`, {
      headers: { cookie: cookiePair },
    });
    expect(profileRes.status).toBe(200);
    const profileBody = (await profileRes.json()) as {
      userEmail: string;
      sessionId: string;
    };
    expect(profileBody.userEmail).toBe('express@sea-auth.test');
    expect(profileBody.sessionId).toBeTruthy();

    // 6. Cross-origin CSRF attack rejected with 403
    const csrfRes = await fetch(`${baseUrl}/api/auth/sign-out`, {
      method: 'POST',
      headers: {
        origin: 'https://evil.example',
        cookie: cookiePair,
      },
    });
    expect(csrfRes.status).toBe(403);

    // 7. Legitimate sign-out revokes session and clears cookie
    const signOutRes = await fetch(`${baseUrl}/api/auth/sign-out`, {
      method: 'POST',
      headers: {
        origin: baseUrl,
        cookie: cookiePair,
      },
    });
    expect(signOutRes.status).toBe(200);
    expect(signOutRes.headers.get('set-cookie')).toContain('Max-Age=0');

    // 8. Reusing revoked cookie is rejected
    const afterSignOutRes = await fetch(`${baseUrl}/api/profile`, {
      headers: { cookie: cookiePair },
    });
    expect(afterSignOutRes.status).toBe(401);
  });
});
