# `@sea-auth/vue`

Official Vue 3 and Nuxt composables, reactive state refs, and `app.use()` plugin installer built on `@sea-auth/client`.

## Exports

- `SEA_AUTH_INJECTION_KEY` — Typed Vue `InjectionKey` symbol (`Symbol('sea-auth')`).
- `createSeaAuthPlugin(options)` — Vue `Plugin` installer (`app.use(createSeaAuthPlugin({ client }))`) providing `SEA_AUTH_INJECTION_KEY` and `app.config.globalProperties.$seaAuth`.
- `provideSeaAuth(client, options?)` — Standalone context provider & Nuxt plugin helper.
- `runWithSeaAuth(instance, fn)` — Scoped execution helper for SSR / unit tests.
- `useSeaAuth()` — Access the client, reactive refs, and workspace helpers.
- `useSession()` — Reactive `session`, `user`, `status`, `isAuthenticated`, `isPending`, `signIn`, `signUp`, `signOut`, and `refresh`.
- `useUser()` — Reactive `user`, `isAuthenticated`, `updateAccount`, and `verifyEmail`.
- `useOrganization()` — Reactive multi-tenant organization list, switcher, and RBAC actions.
- `usePermission(input)` — Reactive RBAC/ABAC permission check composable.
