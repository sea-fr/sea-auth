# Sea Auth Examples & Starter Templates

Official standalone examples and Phase 9 starter templates demonstrating **Sea Auth** across frameworks, databases, and deployment runtimes:

| Directory | Stack | Highlights |
| :--- | :--- | :--- |
| [`nextjs-drizzle-postgres/`](./nextjs-drizzle-postgres) | Next.js 15 App Router + Drizzle ORM + PostgreSQL | DAL-verified `requireServerSession()`, Drizzle schema, `@sea-auth/rbac` |
| [`seakit-sqlite/`](./seakit-sqlite) | Seakit (`@sea/kit`) + `node:sqlite` + Passkeys | Zero external DB, `createSeaAuthHandle()`, WebAuthn Passkeys + RBAC |
| [`hono-cloudflare-workers/`](./hono-cloudflare-workers) | Hono + Cloudflare Workers | Edge Web Standard middleware, `requireHonoAuth()`, Wrangler config |
| [`express-prisma-mysql/`](./express-prisma-mysql) | Express + Prisma ORM + MySQL | Interactive Prisma transactions, TOTP 2FA (`@sea-auth/two-factor`) |
| [`forgejs-auth/`](./forgejs-auth) | ForgeJS (`@forge-fr/http`) | Native `AuthStrategy`, role & permission guards |
| [`zee-auth/`](./zee-auth) | Zee (`@zee-js/zee`) | `.derive()` context, declarative macros, route guards |
