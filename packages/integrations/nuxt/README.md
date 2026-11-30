# `@sea-auth/nuxt`

Official Nuxt 3/4 (Nitro & h3) integration for Sea Auth.

## Usage

### 1. Auth Catch-All Endpoint (`server/api/auth/[...].ts`)

```ts
import { defineEventHandler } from 'h3';
import { createNuxtAuthHandler } from '@sea-auth/nuxt';
import { auth } from '~/server/utils/auth';

export default defineEventHandler(createNuxtAuthHandler(auth));
```

### 2. Server Middleware (`server/middleware/auth.ts`)

```ts
import { defineEventHandler } from 'h3';
import { createNuxtAuthMiddleware } from '@sea-auth/nuxt';
import { auth } from '~/server/utils/auth';

export default defineEventHandler(createNuxtAuthMiddleware(auth));
```
