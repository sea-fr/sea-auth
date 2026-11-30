# `@sea-auth/sveltekit`

Official SvelteKit integration for Sea Auth with `sequence()`-composable `Handle` hook and route guards.

## Usage (`src/hooks.server.ts`)

```ts
import { sequence } from '@sveltejs/kit/hooks';
import { createSvelteKitHandle } from '@sea-auth/sveltekit';
import { auth } from '$lib/server/auth';

export const handle = sequence(createSvelteKitHandle(auth));
```
