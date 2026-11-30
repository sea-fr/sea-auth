# `@sea-auth/fastify`

Official Fastify plugin, request decorator, and `preHandler` route guards for Sea Auth.

## Usage

```ts
import Fastify from 'fastify';
import { SeaAuth } from 'sea-auth';
import { createFastifyAuthPlugin, requireFastifyAuth } from '@sea-auth/fastify';

const auth = SeaAuth({ database: adapter, secret: process.env.SEA_AUTH_SECRET! });
const app = Fastify();

await app.register(createFastifyAuthPlugin(auth));

app.get('/api/me', { preHandler: [requireFastifyAuth()] }, async (request) => {
  return { user: request.seaAuth?.user };
});
```
