# `@sea-auth/react`

Official React 18/19 and Next.js reactive hooks and SSR-safe provider built on `@sea-auth/client`.

## Exports

- `SeaAuthProvider` — SSR-safe context provider with optional `initialUser`, `initialSession`, and `initialOrganizations` hydration.
- `useSeaAuth()` — Access the underlying `SeaAuthClient`, reactive session snapshot, and organization workspace switcher.
- `useSession()` — Subscribe to reactive session status, active user, session record, and sign-in/sign-up/sign-out actions via `useSyncExternalStore`.
- `useUser()` — Focused user profile hook with `updateAccount`, `verifyEmail`, and `refresh`.
- `useOrganization()` — Multi-tenant organization list, active workspace switching, creation, membership, and invitation acceptance.
- `usePermission(input)` — Reactive RBAC/ABAC permission evaluation keyed to the active user and organization.

## Quick Start

```tsx
import { createAuthClient } from '@sea-auth/client';
import { SeaAuthProvider, useSession, usePermission } from '@sea-auth/react';

const authClient = createAuthClient({ basePath: '/api/auth' });

export function App({ children }: { children: React.ReactNode }) {
  return <SeaAuthProvider client={authClient}>{children}</SeaAuthProvider>;
}

export function DashboardActions() {
  const { user, signOut } = useSession();
  const { allowed } = usePermission({ permission: 'project:delete' });

  return (
    <div>
      <span>{user?.email}</span>
      {allowed && <button type="button">Delete Project</button>}
      <button type="button" onClick={() => void signOut()}>Sign Out</button>
    </div>
  );
}
```
