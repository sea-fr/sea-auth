# `@sea-auth/svelte`

Official Svelte 4/5, SvelteKit, and Seakit (`@sea/kit`) reactive authentication stores built on `@sea-auth/client`.

## Exports

- `createSvelteAuth(client, options?)` — Unified auth bundle exposing `{ session, user, organization, createPermission, destroy }`.
- `createSessionStore(client, options?)` — Standard Svelte `Readable` store (`$session`) with `.current`, `signIn`, `signUp`, `signOut`, and `refresh`.
- `createUserStore(sessionStore, client)` — Derived Svelte `Readable` store (`$user`) with `updateAccount` and `verifyEmail`.
- `createOrganizationStore(client, sessionStore, options?)` — Multi-tenant organization switcher store (`$organization`).
- `createPermissionStore(client, sessionStore, orgStore, input)` — Reactive RBAC permission store (`$permission`) keyed to active user + workspace.
