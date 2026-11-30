# @sea-auth/seakit

First-class native **Sea Auth** integration for **Sea Framework (Seakit / `@sea/kit` & `@sea/server/kit`)**.

## Hooks Setup (`src/hooks.server.ts`)

```ts
import { sequence } from '@sea/kit';
import { createSeaAuthHandle } from '@sea-auth/seakit';
import { auth } from './lib/auth';

export const handle = sequence(createSeaAuthHandle(auth));
```

## Protecting Loaders, Actions & Endpoints

```ts
import { redirect, error, fail } from '@sea/kit';
import { requireSession, requirePermission } from '@sea-auth/seakit';

export const load = async (event) => {
  const { user } = requireSession(event, { redirectTo: '/login', redirect });
  return { user };
};

export const actions = {
  deleteProject: async (event) => {
    const check = await requirePermission(event, 'project:delete', {
      asActionFailure: true,
      fail,
    });
    if ('status' in check) return check;
    // Authorized action logic
  },
};
```
