# `@sea-auth/elysia`

Official Web Standard Elysia integration for Sea Auth.

## Usage

```ts
import { Elysia } from 'elysia';
import { SeaAuth } from 'sea-auth';
import { createElysiaAuthPlugin } from '@sea-auth/elysia';

const auth = SeaAuth({ database: adapter, secret: process.env.SEA_AUTH_SECRET! });
const seaAuth = createElysiaAuthPlugin(auth);

const app = new Elysia()
  .derive(seaAuth.derive)
  .all('/api/auth/*', seaAuth.handler)
  .get('/api/me', ({ user }) => ({ user }), {
    beforeHandle: seaAuth.requireAuth(),
  });
```
