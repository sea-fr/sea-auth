import { describe, expect, it } from 'vitest';
import { SeaAuth, SeaAuthSecurityError, createMemoryAdapter } from 'sea-auth';
import {
  createFastifyAuthPlugin,
  requireFastifyAuth,
  type FastifyHookHandler,
  type FastifyInstanceLike,
  type FastifyReplyLike,
  type FastifyRequestLike,
  type FastifyRouteHandler,
} from '@sea-auth/fastify';

const TEST_SECRET = 'phase4-fastify-secret-with-strong-entropy-0123456789abcdef0123';
const TEST_ORIGIN = 'https://fastify.sea-auth.test';

function createFastifyHarness() {
  const decorated = new Map<string, unknown>();
  const onRequestHooks: FastifyHookHandler[] = [];
  const routes: Array<{ method: readonly string[]; url: string; handler: FastifyRouteHandler }> = [];

  const instance: FastifyInstanceLike = {
    decorateRequest: (prop, val) => {
      decorated.set(prop, val);
    },
    addHook: (name, hook) => {
      if (name === 'onRequest') onRequestHooks.push(hook);
    },
    route: (opts) => {
      routes.push(opts);
    },
  };

  function createReply() {
    let statusCode = 200;
    const headers = new Map<string, string | string[]>();
    let payload: unknown;
    let redirectInfo: { code: number; url: string } | undefined;

    const reply: FastifyReplyLike = {
      code: (code) => {
        statusCode = code;
        return reply;
      },
      header: (name, value) => {
        headers.set(name.toLowerCase(), value);
        return reply;
      },
      getHeader: (name) => headers.get(name.toLowerCase()),
      redirect: (url, code = 302) => {
        statusCode = code;
        redirectInfo = { code, url };
        return reply;
      },
      send: (body) => {
        payload = body;
        return reply;
      },
    };

    return {
      reply,
      result: () => ({ statusCode, headers, payload, redirectInfo }),
    };
  }

  return { instance, decorated, onRequestHooks, routes, createReply };
}

describe('@sea-auth/fastify — Fastify Plugin Integration', () => {
  it('decorates request.seaAuth, mounts /api/auth/* routes, resolves sessions, and guards routes', async () => {
    const auth = SeaAuth({
      secret: TEST_SECRET,
      basePath: '/api/auth',
      trustedOrigins: [TEST_ORIGIN],
      database: createMemoryAdapter(),
      password: { argon2id: { memoryCost: 12288, timeCost: 2, parallelism: 1 } },
    });

    const harness = createFastifyHarness();
    const plugin = createFastifyAuthPlugin(auth);
    await plugin(harness.instance);

    expect(harness.decorated.has('seaAuth')).toBe(true);
    expect(harness.routes.some((r) => r.url === '/api/auth/*')).toBe(true);

    const wildcardRoute = harness.routes.find((r) => r.url === '/api/auth/*')!;

    // 1. Sign up via mounted Fastify route
    const signUpReply = harness.createReply();
    await wildcardRoute.handler(
      {
        method: 'POST',
        url: '/api/auth/sign-up',
        protocol: 'https',
        hostname: 'fastify.sea-auth.test',
        headers: {
          host: 'fastify.sea-auth.test',
          origin: TEST_ORIGIN,
          'content-type': 'application/json',
        },
        body: {
          email: 'fastify@sea-auth.test',
          password: 'FastifyStrongPassword!2026',
        },
      },
      signUpReply.reply
    );

    const signUpResult = signUpReply.result();
    expect(signUpResult.statusCode).toBe(201);
    const setCookieHeader = signUpResult.headers.get('set-cookie');
    const firstCookie = Array.isArray(setCookieHeader) ? setCookieHeader[0]! : setCookieHeader!;
    const cookiePair = firstCookie.split(';')[0]!;

    // 2. onRequest populates request.seaAuth & preHandler allows access
    const authedReq: FastifyRequestLike = {
      method: 'GET',
      url: '/api/me',
      headers: { cookie: cookiePair },
      ip: '127.0.0.1',
    };
    const authedReply = harness.createReply();
    for (const hook of harness.onRequestHooks) {
      await hook(authedReq, authedReply.reply);
    }
    expect(authedReq.seaAuth?.user?.email).toBe('fastify@sea-auth.test');

    const guard = requireFastifyAuth();
    await guard(authedReq, authedReply.reply);
    expect(authedReply.result().statusCode).toBe(200);

    // 3. Unauthenticated preHandler returns 401 or safe redirect and blocks open redirect
    const anonReq: FastifyRequestLike = { method: 'GET', url: '/api/me', headers: {} };
    const anonReply = harness.createReply();
    for (const hook of harness.onRequestHooks) {
      await hook(anonReq, anonReply.reply);
    }
    await guard(anonReq, anonReply.reply);
    expect(anonReply.result().statusCode).toBe(401);

    const redirectReply = harness.createReply();
    await requireFastifyAuth({ redirectTo: '/login' })(anonReq, redirectReply.reply);
    expect(redirectReply.result().redirectInfo).toEqual({ code: 302, url: '/login' });

    await expect(
      requireFastifyAuth({ redirectTo: 'https://evil.example' })(anonReq, harness.createReply().reply)
    ).rejects.toThrow(SeaAuthSecurityError);

    await auth.destroy();
  });
});
