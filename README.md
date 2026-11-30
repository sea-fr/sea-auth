# Sea Auth (`https://github.com/sea-fr/sea-auth`)

**Authentication Made Simple, Security Made Powerful.**

Sea Auth is a lightweight, TypeScript-first, framework-agnostic, and database-agnostic authentication & multi-tenant RBAC library across **32 modular packages** (`v0.1.0`, MIT License).

---

## Quick Start

```bash
npm install sea-auth @sea-auth/seakit @sea-auth/drizzle @sea-auth/client
```

```ts
import { SeaAuth, createMemoryAdapter } from 'sea-auth';
import { rbacPlugin } from '@sea-auth/rbac';

export const auth = SeaAuth({
  secret: process.env.SEA_AUTH_SECRET!,
  trustedOrigins: ['https://app.example.com'],
  database: createMemoryAdapter(),
  plugins: [rbacPlugin()],
});

await auth.init();
```

---

## 32 Workspace Packages

| Category | Packages |
| :--- | :--- |
| **Core & Abstraction** | `sea-auth`, `@sea-auth/adapters`, `@sea-auth/http` |
| **Native Database Drivers** | `@sea-auth/sqlite`, `@sea-auth/postgres`, `@sea-auth/mysql`, `@sea-auth/mongodb`, `@sea-auth/redis` |
| **ORM Integrations** | `@sea-auth/drizzle`, `@sea-auth/prisma` |
| **10 Framework Integrations** | `@sea-auth/seakit`, `@sea-auth/sveltekit`, `@sea-auth/nextjs`, `@sea-auth/nuxt`, `@sea-auth/hono`, `@sea-auth/elysia`, `@sea-auth/express`, `@sea-auth/fastify`, `@sea-auth/forge-fr`, `@sea-auth/zee` |
| **Auth Plugins & OAuth** | `@sea-auth/oauth`, `@sea-auth/google`, `@sea-auth/github`, `@sea-auth/microsoft`, `@sea-auth/facebook`, `@sea-auth/magic-link`, `@sea-auth/otp`, `@sea-auth/two-factor`, `@sea-auth/passkey` |
| **Authorization, Client & CLI** | `@sea-auth/rbac`, `@sea-auth/client`, `@sea-auth/cli` |

---

## Documentation & AI Agent Endpoints

- **Documentation & Roadmap**: [`docs/`](./docs)
- **GitHub Sync & npm Publish Plan**: [`docs/GITHUB_SYNC_AND_NPM_PUBLISH_PLAN.md`](./docs/GITHUB_SYNC_AND_NPM_PUBLISH_PLAN.md)
- **Feature & Competitor Matrix**: [`SEA_AUTH_FEATURE_MATRIX.md`](./SEA_AUTH_FEATURE_MATRIX.md)
- **AI Agent Index (`llm.txt`)**: [`docs/llms/llm.txt`](./docs/llms/llm.txt)
- **AI Agent Full Corpus (`llm-full.txt`)**: [`docs/llms/llm-full.txt`](./docs/llms/llm-full.txt)

---

## Verification & Benchmarks

```bash
npm run build:packages
npm run lint
npm run test
npm run release:check
npm run bench
```

---

## Security & License

- **Security Policy**: See [`SECURITY.md`](./SECURITY.md)
- **Contributing Guide**: See [`CONTRIBUTING.md`](./CONTRIBUTING.md)
- **Code of Conduct**: See [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md)
- **License**: [MIT](./LICENSE)
