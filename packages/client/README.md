# `@sea-auth/client`

Lightweight, **zero-dependency**, type-safe, cookie-first, SSR-safe Fetch client SDK for Sea Auth.

## Key Characteristics

- **Zero Runtime Dependencies**: Uses Web Standard `fetch`, `Headers`, `URL`, `URLSearchParams`, and `AbortController`.
- **Cookie-First by Default**: Sends `credentials: 'include'` and `X-Requested-With: SeaAuthClient` automatically—never reads `HttpOnly` cookies or writes tokens to `localStorage`/`sessionStorage`.
- **SSR & Edge Safe**: Supports custom `fetch` injection (e.g. Seakit/SvelteKit `event.fetch`), async per-request `headers` factories (for SSR cookie forwarding), and safe `baseURL` validation.
- **Ergonomic Result Model**: Returns `{ data, error, response }` by default, or throws `SeaAuthClientError` when `throwOnError: true` or wrapped with `unwrapResult()`.
- **Reactive Session Store**: Built-in framework-agnostic `client.session` (`getSnapshot`, `subscribe`, `refresh`) compatible with React `useSyncExternalStore`, Svelte, Vue, Solid, and vanilla JS.

## Usage

```ts
import { createAuthClient } from '@sea-auth/client';

export const authClient = createAuthClient({
  baseURL: 'https://app.example.com',
  basePath: '/api/auth',
});

const { data, error } = await authClient.signIn({
  email: 'ada@example.com',
  password: 'CorrectHorseBatteryStaple!2026',
});
```
