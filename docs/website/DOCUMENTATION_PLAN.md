# Sea Auth — Documentation Architecture & Content Plan (`DOCUMENTATION_PLAN.md`)

## 1. Portal Architecture

The Sea Auth website combines two cohesive experiences under a single Ocean-inspired Developer Infrastructure design system with shared Light / Dark / System theming:

1. **Official Landing Page (`/`)**:
   - Sticky 3-zone responsive navbar with minimalist wave-shield logo, concise navigation, theme switcher, and primary CTA.
   - All 11 required sections: Hero with live verified quickstart code, Product Highlights, Developer Experience step-by-step comparison, Responsive SVG Architecture Diagram, Framework Integrations (8 official frameworks with Seakit highlighted), Database & ORM Support (Native + Drizzle + Prisma), Plugin Ecosystem (10 verified plugins), Security Philosophy, Installation CTA, and Structured Footer.
2. **Technical Documentation Portal (`/docs`, `/docs/:slug`)**:
   - 3-column desktop layout: collapsible Left Sidebar (12 structured sections), readable Main Prose + syntax-highlighted Code Blocks with Copy button & Breadcrumbs & Previous/Next navigation, and Right Table of Contents (`On this page`).
   - Built-in static Full-Text Search modal (`Cmd+K` / `Ctrl+K`) indexing page titles, section headings, content, and verified API symbol names with keyboard navigation and term highlighting.
   - Mobile collapsible navigation drawer and responsive tables/code blocks.
3. **Interactive Developer Workbench (`/workbench`)**:
   - Preserves direct access to the existing live browser-runnable Sea Auth Core, Database, Framework, Plugin, RBAC, and Client/CLI sandboxes without cluttering the marketing site.

---

## 2. Documentation Content Map (12 Sections)

- **A. Getting Started**: `introduction`, `installation`, `quick-start`, `configuration`
- **B. Core Concepts**: `architecture`, `lifecycle-and-users`, `events-and-plugins`, `error-handling-and-types`
- **C. Authentication**: `authentication-flows` (Sign Up, Sign In, Sign Out, Get User/Session, Change/Forgot/Reset Password, Email Verification, Account Management)
- **D. Session Management**: `sessions-and-cookies` (Creation, Validation, Expiration, Rotation, Revocation, Multi-Device, Cookies, Security)
- **E. Database**: `database-overview`, `native-drivers` (PostgreSQL, MySQL, SQLite, MongoDB, Redis & Hybrid)
- **F. ORM Integrations**: `drizzle-orm` (PG/MySQL/SQLite, custom mapping, transactions, Drizzle Kit ownership), `prisma-orm` (PG/MySQL/SQLite/MongoDB, model mapping, `$transaction`, Prisma Migrate ownership)
- **G. Plugins**: `oauth-and-providers` (`oauth`, `google`, `github`, `microsoft`, `facebook`), `passwordless-and-mfa` (`magic-link`, `otp`, `two-factor`, `passkey`), `authorization-rbac` (`@sea-auth/rbac`)
- **H. Framework Integrations**: `seakit`, `hono-and-elysia`, `express-and-fastify`, `nextjs-nuxt-sveltekit`
- **I. Security Guide**: `security-guide` (Argon2id, Hashed Sessions, Cookies, CSRF, Rate Limiting, OAuth/PKCE, Production Checklist)
- **J. Client SDK & CLI**: `client-sdk` (`@sea-auth/client`), `cli` (`sea-auth init | generate | migrate | doctor | info`)
- **K. Reference**: `api-reference` (Core API, Config, Adapters, Plugins, Errors, TypeScript)
- **L. Additional Resources**: `compatibility-and-faq`, `contributing-and-policy` (Contributing, Changelog status, MIT License, Security Policy, Deployment Guide)

---

## 3. Code Verification & SEO Plan

- **Compile-Time & Runtime Snippet Verification**: `tests/docs-examples.test.ts` imports real exports from `sea-auth`, `@sea-auth/http`, `@sea-auth/seakit`, `@sea-auth/hono`, `@sea-auth/drizzle`, `@sea-auth/prisma`, `@sea-auth/rbac`, and `@sea-auth/client` to confirm every documented API signature compiles and executes cleanly.
- **SEO & Social Sharing**:
  - Unique per-route `<title>`, `<meta name="description">`, canonical URL (`window.location.origin + pathname`), Open Graph tags, Twitter/X `summary_large_image` card, JSON-LD `SoftwareApplication` / `TechArticle` structured data.
  - Static assets: `/public/favicon.svg`, `/public/robots.txt`, `/public/sitemap.xml`, and generated Open Graph preview image.
- **Deployment Configurations**: Static hosting configs + deployment README (`docs/website/WEBSITE_DEPLOYMENT.md`, `docs/website/CONTRIBUTING_DOCS.md`, `public/_redirects`, `vercel.json`).
