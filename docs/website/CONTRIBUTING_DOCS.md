# Contributing to Sea Auth Documentation

Thank you for helping keep the Sea Auth documentation accurate, concise, and developer-friendly.

---

## 1. Documentation Architecture

All documentation content lives in typed TypeScript modules under `src/website/content/`:

| File | Scope |
| --- | --- |
| `src/website/content/types.ts` | Structured block schema (`paragraph`, `list`, `code`, `table`, `note`, `DocPage`). |
| `src/website/content/docs-core.ts` | Getting Started, Core Concepts, Authentication Flows, Session Management. |
| `src/website/content/docs-ecosystem.ts` | Database Adapters, Edge & Serverless DBs, Drizzle ORM, Prisma ORM, OAuth, MFA/Passkeys, RBAC, Enterprise SAML/SCIM/Admin, API Keys/JWT/Audit, and all 10 Framework Integrations. |
| `src/website/content/docs-reference.ts` | Security Guide, Client SDK, CLI, UI Component Kits, API & Error Reference, Compatibility & FAQ, Contributing & Policy, Changelog. |
| `src/website/content/ai-guardrails.ts` | Global and per-page anti-hallucination rules (`GLOBAL_FORBIDDEN_APIS`, `PAGE_AI_METADATA`), plus `TOPIC_BUNDLES`. |
| `src/website/content/llms.ts` | Generates `/llms.txt`, `/llms-full.txt`, 6 `/llms-*.txt` topic bundles, `/docs/<slug>.md`, `/packages/<pkg>.md`, `SKILL.md`, `AGENTS.md`, `.cursorrules`, and `CLAUDE.md`. |
| `src/website/content/generated-api-index.ts` | Auto-generated TypeScript module containing all 45 package `.d.ts` symbol contracts (`794` symbols) and token metrics. |
| `src/website/content/index.ts` | Aggregates `ALL_DOC_PAGES`, generates sidebar groups (`DOCS_NAV`), and powers `searchDocs()`. |

---

## 2. Accuracy & Verification Rules

1. **Document only verified exports**: Every package name, function name, option property, and CLI flag documented in `src/website/` must exist in the corresponding package under `packages/`.
2. **Keep `src/website/` decoupled**: Never add runtime imports from `sea-auth`, `@sea-auth/*`, or `packages/*` inside `src/website/`. This guarantees the static website remains fast and independent of runtime engine internals.
3. **No raw HTML injection**: Never use `dangerouslySetInnerHTML`. Use structured `DocBlock` nodes and inline backticks (`` `symbol` ``) rendered safely via React JSX.
4. **Synchronize AI-native artifacts & repo mirrors**: Whenever you edit documentation or package exports, run `npm run generate:ai-docs`. This automatically updates `public/` (`sitemap.xml`, `llms.txt`, `api-index.json`, `packages.json`, `/docs/*.md`, `/packages/*.md`), root `SKILL.md`, and the in-repository mirrors under `docs/llms/*` and `docs/portal/*.md`.

---

## 3. Adding a New Documentation Page

1. Add a new `DocPage` entry in the appropriate file (`docs-core.ts`, `docs-ecosystem.ts`, or `docs-reference.ts`) with a unique URL `slug`, `category`, `title`, `description`, `apiSymbols`, and `sections`.
2. Register the page slug in `TOPIC_BUNDLES` and `PAGE_AI_METADATA` inside `src/website/content/ai-guardrails.ts`.
3. Run `npm run generate:ai-docs` to generate `public/docs/<slug>.md`, `docs/portal/<slug>.md`, and the `<url><loc>https://sea-auth.pages.dev/docs/<slug></loc></url>` entry in `public/sitemap.xml`.
4. If introducing new API examples, add compile-time and runtime assertions in `tests/docs-examples.test.ts` and `tests/ai-native-docs.test.ts`.
5. Run verification before opening a pull request:

```bash
npm run generate:ai-docs
npm run test
npm run lint
npm run build
```

