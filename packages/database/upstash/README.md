# `@sea-auth/upstash`

Official HTTP REST **Upstash Redis** client, session repository, distributed sliding-window rate limiter, and hybrid database adapter for [Sea Auth](https://github.com/sea-fr/sea-auth).

Built strictly on Web Standard `fetch()` with zero Node.js TCP socket dependencies — runs natively on **Cloudflare Workers**, **Vercel Edge Functions**, **Deno**, **Bun**, and **Node.js >= 20**.

## Installation

```bash
npm install sea-auth @sea-auth/upstash
```

## Quick Start (Cloudflare Workers / Vercel Edge)

```ts
import { SeaAuth } from 'sea-auth';
import { createD1Adapter } from '@sea-auth/d1';
import {
  createUpstashRedisClient,
  createUpstashRateLimitStore,
  createHybridUpstashAdapter,
} from '@sea-auth/upstash';

const upstash = createUpstashRedisClient({
  url: env.UPSTASH_REDIS_REST_URL,
  token: env.UPSTASH_REDIS_REST_TOKEN,
});

const auth = SeaAuth({
  secret: env.SEA_AUTH_SECRET,
  database: createHybridUpstashAdapter(createD1Adapter(env.DB), upstash),
  rateLimit: {
    store: createUpstashRateLimitStore(upstash),
  },
});
```

## Features

- Zero TCP / Node-only dependencies — pure HTTPS REST API (`POST /` and `POST /pipeline`).
- Enforces HTTPS endpoints and validates tokens without leaking credentials into exceptions.
- Automatic `EX` TTL expiration for sessions & per-user session index sets (`findByUserId`, `deleteByUserId`).
- Distributed atomic `INCR` + `EXPIRE` rate-limit store for multi-region Edge deployments.
- Composes with any primary `CoreDatabaseAdapter` (`@sea-auth/d1`, `@sea-auth/libsql`, `@sea-auth/postgres`, `@sea-auth/drizzle`, etc.) via `createHybridUpstashAdapter()`.
