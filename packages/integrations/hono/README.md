# `@sea-auth/hono`

Official Web Standard Hono integration for Sea Auth. Runs natively on Node.js, Bun, Deno, and Edge runtimes.

## Usage

```ts
import { Hono } from 'hono';
import { SeaAuth } from 'sea-auth';
import {
  createHonoAuthHandler,
  createHonoAuthMiddleware,
  requireHonoAuth,
  type SeaAuthHonoVariables,
} from '@sea-auth/hono';

const auth = SeaAuth({ database: adapter, secret: process.env.SEA_AUTH_SECRET! });
const app = new Hono<{ Variables: SeaAuthHonoVariables }>();

app.use('*', createHonoAuthMiddleware(auth));
app.on(['GET', 'POST', 'PUT', 'PATCH', 'DELETE'], '/api/auth/*', createHonoAuthHandler(auth));

app.get('/api/me', requireHonoAuth(), (c) => {
  return c.json({ user: c.get('user') });
});
```
