# Contributing to Sea Auth

Thank you for contributing to **Sea Auth** — a lightweight, modular, TypeScript-first authentication library.

## Monorepo Workspace Structure

Sea Auth is organized into 32 focused packages under `packages/`:

- **Core Engine**: `packages/core` (`sea-auth`)
- **Database Abstraction & Native Adapters**: `packages/database/{adapters,sqlite,postgres,mysql,mongodb,redis}`
- **ORM Adapters**: `packages/database/orm/{drizzle,prisma}`
- **Official Framework Integrations**: `packages/integrations/{http,seakit,sveltekit,nextjs,nuxt,hono,elysia,express,fastify,forge-fr,zee}`
- **Authentication Plugins**: `packages/plugins/{oauth,google,github,microsoft,facebook,magic-link,otp,two-factor,passkey}`
- **Authorization**: `packages/rbac` (`@sea-auth/rbac`)
- **Client SDK & CLI**: `packages/client` (`@sea-auth/client`), `packages/cli` (`@sea-auth/cli`)

## Local Development & Verification Workflow

1. **Build All Workspace Packages**:
   ```bash
   npm run build:packages
   ```
2. **Run Strict TypeScript Typechecking Across All 32 Packages**:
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
5. **Run Release Readiness Audit**:
   ```bash
   npm run release:check
   ```

## Coding & Security Standards

- **Zero Core Bloat**: Never add ORM, framework, or third-party runtime dependencies to `packages/core`.
- **Strict TypeScript**: All packages must pass `strict: true`, `exactOptionalPropertyTypes: true`, and `noUncheckedIndexedAccess: true`.
- **Adversarial Tests Required**: Every new authentication or authorization feature must include negative security tests in Vitest.
- **Documentation Parity**: Any public export change must be reflected in `src/website/content/` and regenerated into `public/llm.txt` and `public/llm-full.txt`.
