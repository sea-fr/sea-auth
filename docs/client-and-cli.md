# Sea Auth — Client SDK (`@sea-auth/client`) & CLI (`@sea-auth/cli`)

Phase 7 ships Sea Auth's developer tooling layer with zero Core bloat:

1. **`@sea-auth/client`**: Zero-runtime-dependency, strictly typed, cookie-first, SSR-safe Fetch client SDK.
2. **`@sea-auth/cli`**: Unified developer CLI supporting `init`, `generate`, `migrate`, `doctor`, and `info` with path confinement and strict secret redaction.

---

## 1. `@sea-auth/client`

### Design Guarantees
- **Zero Runtime Dependencies**: Built exclusively on Web Standards (`fetch`, `Headers`, `URL`, `URLSearchParams`, `AbortController`). Works identically in browsers, Node.js >= 20, Bun, Deno, Cloudflare Workers, and Vercel Edge.
- **Cookie-First Security**: Defaults to `credentials: 'include'` and attaches `X-Requested-With: SeaAuthClient`. Never touches `localStorage` or `sessionStorage`. Optional bearer tokens (`setBearerToken`) live strictly in JS memory and are wiped automatically on `signOut()` and `deleteAccount()`.
- **Dual Result Ergonomics**: Every method returns `{ data, error, response }` by default. Pass `throwOnError: true` (globally or per call) or wrap with `unwrapResult()` to throw structured `SeaAuthClientError`.
- **Reactive Session Store**: Built-in framework-agnostic `client.session` (`getSnapshot()`, `subscribe()`, `refresh()`) compatible with React `useSyncExternalStore`, Svelte stores, Vue, Solid, and vanilla TypeScript.
- **Full Core + Plugin Coverage**: Covers all 16 core HTTP routes, OAuth URL builder, Magic Link, Email/Phone OTP, Two-Factor TOTP, WebAuthn Passkeys, RBAC multi-tenant routes, and custom client plugins (`createClientPlugin()`).

### Browser Example

```ts
import { createAuthClient, unwrapResult } from '@sea-auth/client';

export const authClient = createAuthClient({
  basePath: '/api/auth',
});

const { data, error } = await authClient.signIn({
  email: 'ada@example.com',
  password: 'CorrectHorseBatteryStaple!2026',
});

if (!error) {
  console.log('Signed in:', data.user.email);
}
```

### SSR Cookie-Forwarding Example (Seakit / SvelteKit / Next.js)

```ts
import { createAuthClient } from '@sea-auth/client';

export function createServerAuthClient(request: Request, customFetch = fetch) {
  return createAuthClient({
    baseURL: new URL(request.url).origin,
    fetch: customFetch,
    headers: () => {
      const cookie = request.headers.get('cookie');
      return cookie ? { cookie } : {};
    },
  });
}
```

---

## 2. `@sea-auth/cli`

### Command Reference

| Command | Description |
| --- | --- |
| `sea-auth init` | Scaffolds `src/auth.ts`, `src/auth-client.ts`, and secret-free `.env.example` tailored to `--framework`, `--db`, and `--plugins`. |
| `sea-auth generate` | Merge-safe Drizzle ORM (`postgres`, `mysql`, `sqlite`) and Prisma ORM (`postgres`, `mysql`, `sqlite`, `mongodb`) schema generation. |
| `sea-auth migrate` | Generates deterministic SQL DDL bundles (`postgres`, `sqlite`, `mysql`) and executes live SQLite migrations (`up`, `down`, `status`) via `node:sqlite` + `SqlMigrationRunner`. |
| `sea-auth doctor` | Audits Node.js runtime, installed Sea Auth packages, `SEA_AUTH_SECRET` entropy, browser-exposed secret leaks (`VITE_*`/`NEXT_PUBLIC_*`), production HTTPS, and `.gitignore` coverage. |
| `sea-auth info` | Displays Core/CLI version, runtime, detected frameworks/databases/files, and strictly redacted environment variables. |

### Security Invariants
- **Strict Path Confinement**: All output file paths are verified via `path.resolve` + trailing `path.sep` boundary checks so the CLI never reads or writes outside the working directory.
- **Strict Secret Redaction**: `doctor` and `info` unconditionally mask `SEA_AUTH_SECRET`, `*_CLIENT_SECRET`, `*_TOKEN`, `DATABASE_URL` passwords, and `REDIS_URL` credentials in both human-readable and `--json` outputs.
- **Zero Shell Execution**: No subcommand invokes shell commands with user input.
