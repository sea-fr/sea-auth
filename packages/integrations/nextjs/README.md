# `@sea-auth/nextjs`

Official Next.js App Router integration for Sea Auth with DAL-verified Server Component & Server Action helpers.

## Usage

### 1. App Router Catch-All Route (`app/api/auth/[...all]/route.ts`)

```ts
import { createNextRouteHandler } from '@sea-auth/nextjs';
import { auth } from '@/lib/auth';

export const { GET, POST, PUT, PATCH, DELETE } = createNextRouteHandler(auth);
```

### 2. Server Component / Server Action DAL Check

```ts
import { headers } from 'next/headers';
import { redirect } from 'next/navigation';
import { requireServerSession } from '@sea-auth/nextjs';
import { auth } from '@/lib/auth';

export default async function DashboardPage() {
  const { user } = await requireServerSession(auth, headers, {
    redirectTo: '/sign-in',
    redirect,
  });
  return <h1>Welcome, {user.email}</h1>;
}
```
