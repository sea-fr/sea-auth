## Summary

<!-- Describe the purpose of this Pull Request and which @sea-auth/* package(s) it touches. -->

## Affected Packages

- [ ] `sea-auth` (Core Engine)
- [ ] `@sea-auth/adapters` / Database Drivers (`sqlite`, `postgres`, `mysql`, `mongodb`, `redis`, `d1`, `libsql`, `upstash`)
- [ ] ORM Adapters (`@sea-auth/drizzle`, `@sea-auth/prisma`)
- [ ] Framework Integrations (`http`, `seakit`, `sveltekit`, `nextjs`, `nuxt`, `hono`, `elysia`, `express`, `fastify`, `forge-fr`, `zee`)
- [ ] Auth, Security & Enterprise Plugins (`oauth`, `google`, `github`, `microsoft`, `facebook`, `magic-link`, `otp`, `two-factor`, `passkey`, `api-keys`, `jwt`, `audit`, `saml`, `scim`, `admin`, `rbac`)
- [ ] Client, UI Kits & CLI (`@sea-auth/client`, `@sea-auth/react`, `@sea-auth/svelte`, `@sea-auth/vue`, `@sea-auth/ui`, `@sea-auth/cli`)
- [ ] Documentation (`docs/`)

## Verification Checklist

- [ ] `npm run build:packages` succeeds with zero errors (ESM + CJS + `.d.ts` generated)
- [ ] `npm run lint` passes strict TypeScript checks (`exactOptionalPropertyTypes`, no `any`)
- [ ] `npm run test` passes all unit, integration, and OWASP security regression tests
- [ ] `npm run release:check` confirms 45/45 workspace packages are `READY`
- [ ] Security impact reviewed (no plaintext tokens persisted, constant-time comparisons preserved, origin/redirect validation intact)
