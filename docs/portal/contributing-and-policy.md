---
title: "GitHub Sync, Package Release, Contributing & Policy"
slug: "contributing-and-policy"
category: "Resources"
version: "0.1.0"
canonical_url: "https://sea-auth.pages.dev/docs/contributing-and-policy"
markdown_url: "https://sea-auth.pages.dev/docs/contributing-and-policy.md"
topic_bundle: "https://sea-auth.pages.dev/llms-security.txt"
api_index: "https://sea-auth.pages.dev/api-index.json"
estimated_tokens: 1722
---
# GitHub Sync, Package Release, Contributing & Policy

> Official open-source repository (https://github.com/sea-fr/sea-auth), 4-tier topological npm & GitHub Packages release pipeline, contributing guidelines, and MIT license.

- **Canonical URL**: https://sea-auth.pages.dev/docs/contributing-and-policy
- **Markdown URL**: https://sea-auth.pages.dev/docs/contributing-and-policy.md
- **Topic Bundle**: https://sea-auth.pages.dev/llms-security.txt
- **Category**: Resources

## Official Open-Source GitHub Repository

> **Official Public Repository: https://github.com/sea-fr/sea-auth**: All 45 Sea Auth packages, starter templates (examples/), and documentation are published under the MIT License at https://github.com/sea-fr/sea-auth. The repository contains the complete package monorepo, Live-DB & Edge test suites, API freeze verification, architecture guides, and automated publishing workflows.

| Property | Details |
| --- | --- |
| Repository URL | https://github.com/sea-fr/sea-auth |
| License | MIT License (permissive open-source) |
| Workspace Packages (45) | Core engine, native & serverless Edge DB adapters (D1, Turso, Upstash), ORMs, auth/API-key/JWT/audit/SAML/SCIM/admin plugins, 10 frameworks, client SDK, React/Svelte/Vue hooks, UI kit & CLI |
| Starter Templates & Benchmarks | 6 turnkey starters under examples/, Phase 10–13 Edge VM harness (25 Edge packages), and isolated benchmarks (`npm run bench`) |
| Documentation & AI-Native Endpoints | Architecture guides, v1.0.0 migration guide (`docs/MIGRATION_V1.md`), in-repo Markdown portal mirrors (`docs/portal/*.md`, `docs/llms/*`), AI Agent Hub (`/ai`), `/llms.txt`, 6 topic bundles (`/llms-*.txt`), `/docs/<slug>.md`, `/packages/<pkg>.md`, `/api-index.json`, `/packages.json`, `/SKILL.md`, `/AGENTS.md`, `/.cursorrules`, and `/CLAUDE.md` |
| CI/CD & Live-DB Matrix | GitHub Actions CI (`.github/workflows/ci.yml`), containerized Live-DB CI (Postgres 16, MySQL 8.4, MongoDB 7, Redis 7), 2-wave npm staged publishing (`.github/workflows/publish-packages.yml`), Cloudflare Pages deploy, SECURITY.md & CONTRIBUTING.md |

## Automated CI/CD & Topological 2-Wave npm / GitHub Packages Release Pipeline

Releases are published directly through GitHub Actions in https://github.com/sea-fr/sea-auth via .github/workflows/publish-packages.yml and scripts/publish-packages.mjs. All 45 workspace packages are ordered across 4 strict topological tiers and split into 2 dependency-safe publish waves (Wave 1: 23 packages, Wave 2: 22 packages) to respect npm’s 25-package per 24-hour publication limit, using `npm stage publish` (`--stage --tag latest`) and live registry checks (`--wave remaining`, `--status`) so already-published packages never consume daily quota.

| Wave (npm 24h Quota) | Publish Tier | Architectural Layer | Workspace Packages |
| --- | --- | --- | --- |
| Wave 1 (Day 1 · 23 Pkgs ≤ 25) | Tier 1 | Core Engine (1) | `sea-auth` |
| Wave 1 (Day 1 · 23 Pkgs ≤ 25) | Tier 2 | Core Bridges, Standalone RBAC & Client SDK (4) | `@sea-auth/adapters`, `@sea-auth/http`, `@sea-auth/rbac`, `@sea-auth/client` |
| Wave 1 (Day 1 · 23 Pkgs ≤ 25) | Tier 3 (Part A) | Native & Serverless Edge DB Drivers, ORMs & Core Auth/Security Plugins (18) | `@sea-auth/sqlite`, `@sea-auth/postgres`, `@sea-auth/mysql`, `@sea-auth/mongodb`, `@sea-auth/redis`, `@sea-auth/d1`, `@sea-auth/libsql`, `@sea-auth/upstash`, `@sea-auth/drizzle`, `@sea-auth/prisma`, `@sea-auth/oauth`, `@sea-auth/magic-link`, `@sea-auth/otp`, `@sea-auth/two-factor`, `@sea-auth/passkey`, `@sea-auth/api-keys`, `@sea-auth/jwt`, `@sea-auth/audit` |
| Wave 2 (Day 2 / +24h · 22 Pkgs ≤ 25) | Tier 3 (Part B) & Tier 4 | Enterprise SSO/SCIM/Admin, Reactive Hooks, OAuth Providers, 10 Framework Integrations, UI Kit & CLI (22) | `@sea-auth/saml`, `@sea-auth/scim`, `@sea-auth/admin`, `@sea-auth/react`, `@sea-auth/svelte`, `@sea-auth/vue`, `@sea-auth/google`, `@sea-auth/github`, `@sea-auth/microsoft`, `@sea-auth/facebook`, `@sea-auth/seakit`, `@sea-auth/sveltekit`, `@sea-auth/nextjs`, `@sea-auth/nuxt`, `@sea-auth/hono`, `@sea-auth/elysia`, `@sea-auth/express`, `@sea-auth/fastify`, `@sea-auth/forge-fr`, `@sea-auth/zee`, `@sea-auth/ui`, `@sea-auth/cli` |

```bash
// File: Build, Sync Docs, Check Live npm Status & Publish Packages
# 1. Build all 45 packages, regenerate AI-native docs/contracts, and verify release readiness
npm run build:packages
npm run generate:ai-docs
npm run release:check

# 2. Inspect live npmjs.com publication status across all 45 packages
npm run release:status

# 3. Dry-run or stage remaining unpublished packages (<= 25 packages per 24h via npm stage publish)
npm run release:publish:remaining:dry-run
npm run release:publish:remaining

# 4. Stage public repository payload (packages, docs, SKILL.md, AGENTS.md, .github workflows)
npm run release:stage-public
```

## Contributing & Repository-Website Documentation Sync

- Every API documented on the website (`https://sea-auth.pages.dev`) and in repository Markdown files (`README.md`, `SKILL.md`, `docs/`, `packages/*/README.md`) is verified against the compiled `.d.ts` declarations of all 45 packages (`npm run test`).
- Running `npm run generate:ai-docs` (or `npm run build`) automatically synchronizes website documentation with repository artifacts (`SKILL.md`, `docs/llms/*`, `docs/portal/*.md`, `public/docs/*.md`, `public/packages/*.md`, `public/api-index.json`, and `public/packages.json`).
- Run `npm run build:packages && npm run lint && npm run test && npm run release:check` before opening a pull request on `https://github.com/sea-fr/sea-auth`.
- See `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, and `docs/GITHUB_SYNC_AND_NPM_PUBLISH_PLAN.md` in the repository root for complete contribution and release instructions.

## Security Policy & MIT License

Sea Auth is licensed under the MIT License (`LICENSE`). Please report suspected security vulnerabilities privately via GitHub Security Advisories at `https://github.com/sea-fr/sea-auth/security/advisories/new` or `SECURITY.md` rather than opening public issues with exploit payloads.

## Verified Exports & Anti-Hallucination Guardrails

- ONLY import symbols that appear in the Verified Exports list or in https://sea-auth.pages.dev/api-index.json.
- NEVER use subpath imports such as "sea-auth/client", "sea-auth/react", or "sea-auth/adapters/*"; every Sea Auth package exports exclusively from its package root (".").
- NEVER mix Better Auth (`betterAuth()`, `auth.api.getSession`), NextAuth (`NextAuth()`), or Lucia (`new Lucia()`) APIs into Sea Auth code.
