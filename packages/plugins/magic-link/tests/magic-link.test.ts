import { describe, expect, it } from 'vitest';
import { createMemoryAdapter, hashTokenVerifier, SeaAuth } from 'sea-auth';
import { createAuthHandler } from '@sea-auth/http';
import {
  createMemoryMagicLinkStore,
  magicLinkPlugin,
  type MagicLinkDeliveryContext,
  type MagicLinkExtension,
} from '../src/index';

const TEST_SECRET = 'phase5-magic-link-secret-with-strong-entropy-0987654321';
const FAST_PASSWORD_CONFIG = {
  argon2id: { memoryCost: 12288, timeCost: 2, parallelism: 1 },
} as const;

describe('Phase 5 — @sea-auth/magic-link', () => {
  it('issues hashed single-use magic links, verifies via HTTP, creates Core session, and blocks replay & open redirects', async () => {
    const sent: MagicLinkDeliveryContext[] = [];
    const store = createMemoryMagicLinkStore();

    const auth = SeaAuth({
      secret: TEST_SECRET,
      database: createMemoryAdapter(),
      trustedOrigins: ['https://app.example.com'],
      password: FAST_PASSWORD_CONFIG,
      plugins: [
        magicLinkPlugin({
          store,
          maxRequestsPerWindow: 3,
          sendMagicLink: (ctx) => {
            sent.push(ctx);
          },
        }),
      ],
    });
    await auth.init();

    const handler = createAuthHandler(auth);
    const ml = auth.getExtension<MagicLinkExtension>('magic-link')!;

    // 1. Open redirect attempt is rejected before token issuance
    await expect(
      ml.request({
        email: 'maya@example.com',
        redirectTo: 'https://evil.attacker.com/phish',
      })
    ).rejects.toMatchObject({ code: 'SECURITY_OPEN_REDIRECT_BLOCKED' });

    // 2. Request via HTTP route
    const reqRes = await handler(
      new Request('https://app.example.com/api/auth/magic-link/request', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          email: 'Maya@Example.com',
          name: 'Maya Lin',
          redirectTo: 'https://app.example.com/welcome',
        }),
      })
    );
    expect(reqRes.status).toBe(200);
    expect(sent).toHaveLength(1);

    const delivery = sent[0]!;
    expect(delivery.email).toBe('maya@example.com');
    expect(delivery.url).toContain('token=');

    // 3. Raw token MUST NOT exist directly in store; only SHA-256 hash is stored
    expect(await store.findByTokenHash(delivery.token)).toBeNull();
    const storedRecord = await store.findByTokenHash(hashTokenVerifier(delivery.token));
    expect(storedRecord?.email).toBe('maya@example.com');

    // 4. Verify via HTTP GET -> redirects to safe destination + sets HttpOnly session cookie
    const verifyRes = await handler(
      new Request(`https://app.example.com/api/auth/magic-link/verify?token=${encodeURIComponent(delivery.token)}`)
    );
    expect(verifyRes.status).toBe(302);
    expect(verifyRes.headers.get('location')).toBe('https://app.example.com/welcome');
    const setCookie = verifyRes.headers.get('set-cookie')!;
    expect(setCookie).toContain('HttpOnly');

    const session = await auth.getSession({ headers: new Headers({ cookie: setCookie.split(';')[0]! }) });
    expect(session?.user.email).toBe('maya@example.com');
    expect(session?.user.emailVerified).toBe(true);

    // 5. Replay attack on same token -> strictly rejected with AUTH_TOKEN_REPLAYED
    await expect(ml.verify({ token: delivery.token })).rejects.toMatchObject({
      code: 'AUTH_TOKEN_REPLAYED',
    });

    // 6. Rate limiting prevents inbox bombing (request #1 used above; #2 & #3 allowed; #4 blocked)
    await ml.request({ email: 'maya@example.com', ipAddress: '203.0.113.10' });
    await ml.request({ email: 'maya@example.com', ipAddress: '203.0.113.10' });
    await ml.request({ email: 'maya@example.com', ipAddress: '203.0.113.10' });
    await expect(
      ml.request({ email: 'maya@example.com', ipAddress: '203.0.113.10' })
    ).rejects.toMatchObject({ code: 'SECURITY_RATE_LIMITED' });

    await auth.destroy();
  });

  it('enforces anti-enumeration when autoCreateUser is false and rejects expired tokens', async () => {
    const sent: MagicLinkDeliveryContext[] = [];
    const store = createMemoryMagicLinkStore();

    const auth = SeaAuth({
      secret: TEST_SECRET,
      database: createMemoryAdapter(),
      trustedOrigins: ['https://app.example.com'],
      password: FAST_PASSWORD_CONFIG,
      plugins: [
        magicLinkPlugin({
          store,
          autoCreateUser: false,
          sendMagicLink: (ctx) => {
            sent.push(ctx);
          },
        }),
      ],
    });
    await auth.init();

    const ml = auth.getExtension<MagicLinkExtension>('magic-link')!;

    // Unknown user still gets { accepted: true }, but no email is sent
    const res = await ml.request({ email: 'ghost@example.com' });
    expect(res).toEqual({ accepted: true });
    expect(sent).toHaveLength(0);

    // Expired token test
    const expiredRaw = 'expired-token-value-with-more-than-sixteen-chars';
    await store.create({
      id: 'mlk_expired',
      email: 'ghost@example.com',
      tokenHash: hashTokenVerifier(expiredRaw),
      expiresAt: new Date(Date.now() - 10_000),
      consumedAt: null,
    });
    await expect(ml.verify({ token: expiredRaw })).rejects.toMatchObject({
      code: 'AUTH_TOKEN_EXPIRED',
    });

    await auth.destroy();
  });
});
