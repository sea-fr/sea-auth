import { Hono } from 'hono';
import { SeaAuth, createMemoryAdapter } from 'sea-auth';
import {
  createHonoAuthHandler,
  createHonoAuthMiddleware,
  requireHonoAuth,
  type SeaAuthHonoVariables,
} from '@sea-auth/hono';

interface WorkerEnv {
  SEA_AUTH_SECRET: string;
  APP_ORIGIN?: string;
}

const sharedMemoryDb = createMemoryAdapter();

function createAuth(env: WorkerEnv) {
  return SeaAuth({
    appName: 'Sea Auth Hono Edge',
    basePath: '/api/auth',
    secret: env.SEA_AUTH_SECRET,
    trustedOrigins: [env.APP_ORIGIN ?? 'http://localhost:8787'],
    database: sharedMemoryDb,
    cookie: {
      httpOnly: true,
      sameSite: 'lax',
      secure: (env.APP_ORIGIN ?? '').startsWith('https://'),
    },
  });
}

const app = new Hono<{ Bindings: WorkerEnv; Variables: SeaAuthHonoVariables }>();

app.use('*', async (c, next) => {
  const auth = createAuth(c.env);
  await auth.init();
  const middleware = createHonoAuthMiddleware(auth);
  return middleware(c, next);
});

app.all('/api/auth/*', async (c) => {
  const auth = createAuth(c.env);
  await auth.init();
  return createHonoAuthHandler(auth)(c);
});

app.get('/api/me', requireHonoAuth(), (c) => {
  return c.json({
    user: c.get('user'),
    session: c.get('session'),
  });
});

app.get('/', (c) => c.json({ ok: true, service: 'sea-auth-hono-worker' }));

export default app;
