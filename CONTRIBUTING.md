# Contributing to Sea Auth

Thank you for contributing to **Sea Auth** — a lightweight, modular, TypeScript-first authentication library.

## Monorepo Workspace Structure

Sea Auth is organized into 45 focused packages under `packages/`:

- **Core Engine**: `packages/core` (`sea-auth`)
- **Database Abstraction & Native Adapters**: `packages/database/{adapters,sqlite,postgres,mysql,mongodb,redis}`
- **Edge & Serverless Database Adapters**: `packages/database/{d1,libsql,upstash}`
- **ORM Adapters**: `packages/database/orm/{drizzle,prisma}`
- **Official Framework Integrations**: `packages/integrations/{http,seakit,sveltekit,nextjs,nuxt,hono,elysia,express,fastify,forge-fr,zee}`
- **Authentication, API Security & Enterprise Plugins**: `packages/plugins/{oauth,google,github,microsoft,facebook,magic-link,otp,two-factor,passkey,api-keys,jwt,audit,saml,scim,admin}`
- **Authorization**: `packages/rbac` (`@sea-auth/rbac`)
- **Client SDK, Frontend Hooks, UI Kits & CLI**: `packages/client` (`@sea-auth/client`), `packages/{react,svelte,vue,ui}`, `packages/cli` (`@sea-auth/cli`)

## Local Development & Verification Workflow

1. **Build All Workspace Packages**:
   ```bash
   npm run build:packages
   ```
2. **Run Strict TypeScript Typechecking Across All 45 Packages**:
   ```bash
   npm run lint
   ```
3. **Run All Unit, Integration, and OWASP Security Suites**:
   ```bash
   npm run test
   ```
4. **Run Separated Performance Benchmarks**:
   ```bash
   npm run bench
   npm run bench:db
   ```
5. **Run Release Readiness Audit & Sync AI-Native Documentation**:
   ```bash
   npm run release:check
   npm run generate:ai-docs
   ```

## Coding & Security Standards

- **Zero Core Bloat**: Never add ORM, framework, or third-party runtime dependencies to `packages/core`.
- **Strict TypeScript**: All packages must pass `strict: true`, `exactOptionalPropertyTypes: true`, and `noUncheckedIndexedAccess: true`.
- **Adversarial Tests Required**: Every new authentication or authorization feature must include negative security tests in Vitest.
- **Documentation Parity**: Any public export or documentation change must be updated in `src/website/content/` and synchronized via `npm run generate:ai-docs` (which updates `public/`, root `SKILL.md`, `docs/llms/*`, and `docs/portal/*.md`).

