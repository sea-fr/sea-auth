# Contributing to Sea Auth Documentation

Thank you for helping keep the Sea Auth documentation accurate, concise, and developer-friendly.

---

## 1. Documentation Architecture

All documentation content lives in typed TypeScript modules under `src/website/content/`:

| File | Scope |
| --- | --- |
| `src/website/content/types.ts` | Structured block schema (`paragraph`, `list`, `code`, `table`, `note`, `DocPage`). |
| `src/website/content/docs-core.ts` | Getting Started, Core Concepts, Authentication Flows, Session Management. |
| `src/website/content/docs-ecosystem.ts` | Database Adapters, Drizzle ORM, Prisma ORM, OAuth, MFA/Passkeys, RBAC, and all 8 Framework Integrations. |
| `src/website/content/docs-reference.ts` | Security Guide, Client SDK, CLI, API & Error Reference, Compatibility & FAQ, Contributing & Policy. |
| `src/website/content/index.ts` | Aggregates `ALL_DOC_PAGES`, generates sidebar groups (`DOCS_NAV`), and powers `searchDocs()`. |

---

## 2. Accuracy & Verification Rules

1. **Document only verified exports**: Every package name, function name, option property, and CLI flag documented in `src/website/` must exist in the corresponding package under `packages/`.
2. **Keep `src/website/` decoupled**: Never add runtime imports from `sea-auth`, `@sea-auth/*`, or `packages/*` inside `src/website/`. This guarantees the static website remains fast and independent of runtime engine internals.
3. **No raw HTML injection**: Never use `dangerouslySetInnerHTML`. Use structured `DocBlock` nodes and inline backticks (`` `symbol` ``) rendered safely via React JSX.
4. **Keep `sitemap.xml` synchronized**: Whenever you add or rename a documentation page slug, update `public/sitemap.xml`. The automated test in `tests/docs-examples.test.ts` enforces 100% slug parity.
5. **Mark unimplemented roadmap items honestly**: Any Phase 8 work (such as formal benchmarks, CI/CD release automation, or future `v1.0.0` changelog entries) must be clearly labeled as planned until implemented.

---

## 3. Adding a New Documentation Page

1. Add a new `DocPage` entry in the appropriate file (`docs-core.ts`, `docs-ecosystem.ts`, or `docs-reference.ts`) with a unique URL `slug`, `category`, `title`, `description`, `apiSymbols`, and `sections`.
2. Add the corresponding `<url><loc>https://sea-auth.dev/docs/<slug></loc></url>` entry in `public/sitemap.xml`.
3. If introducing new API examples, add compile-time and runtime assertions in `tests/docs-examples.test.ts`.
4. Run verification before opening a pull request:

```bash
npm run test
npm run lint
npm run build
```
