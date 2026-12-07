---
title: "Compatibility, Troubleshooting & FAQ"
slug: "compatibility-and-faq"
category: "Resources"
version: "0.1.0"
canonical_url: "https://sea-auth.pages.dev/docs/compatibility-and-faq"
markdown_url: "https://sea-auth.pages.dev/docs/compatibility-and-faq.md"
topic_bundle: "https://sea-auth.pages.dev/llms-security.txt"
api_index: "https://sea-auth.pages.dev/api-index.json"
estimated_tokens: 1180
---
# Compatibility, Troubleshooting & FAQ

> Verified package status matrix, practical troubleshooting for CORS/cookies/reverse proxies, and frequently asked architectural questions.

- **Canonical URL**: https://sea-auth.pages.dev/docs/compatibility-and-faq
- **Markdown URL**: https://sea-auth.pages.dev/docs/compatibility-and-faq.md
- **Topic Bundle**: https://sea-auth.pages.dev/llms-security.txt
- **Category**: Resources

## Verified Compatibility Matrix (Phases 1–13 Complete · v1.0.0 GA Ready)

| Category | Implemented & Verified | Post-GA Roadmap (v1.x+) |
| --- | --- | --- |
| Runtimes | Node.js >= 20 (CI matrix 22.x & 24.x), Cloudflare Workers, Vercel Edge, Deno & Bun (25 packages audited by esbuild neutral platform + Edge VM) | Expanded edge adapter benchmarks |
| Databases | PostgreSQL 16, MySQL 8.4, SQLite, MongoDB 7, Redis 7 (Live-DB CI verified), plus Edge/Serverless Cloudflare D1 (@sea-auth/d1), Turso/libSQL (@sea-auth/libsql), Upstash Redis REST (@sea-auth/upstash) | Community adapter ecosystem |
| ORMs | Drizzle ORM (PG/MySQL/SQLite), Prisma ORM v5/v6 (PG/MySQL/SQLite/MongoDB) | Prisma v7 evaluation when stable |
| Backend & Frontend Kits | Seakit, Hono, Express 4/5, Fastify, Elysia, Next.js App Router, Nuxt, SvelteKit, ForgeJS (@forge-fr), Zee (@zee-js) · React, Svelte, Vue hooks & WCAG AA @sea-auth/ui | Additional community framework starters |
| Plugins, Enterprise SSO, Security & Audit | OAuth/OIDC, Social Providers, Magic Link, OTP, TOTP 2FA, Passkeys, RBAC, Scoped API Keys, EdDSA/ES256 JWT + JWKS, Hash-Chained Audit Logs + OTel, SAML 2.0 (Okta/Entra/Google), SCIM 2.0, Admin & Impersonation, Public API Freeze & OWASP Suite | OIDC Dynamic Client Registration (v1.1+) |

## Troubleshooting Common Setup Issues

| Symptom / Error | Root Cause | Resolution |
| --- | --- | --- |
| 403 SECURITY_ORIGIN_MISMATCH on POST /sign-in | Browser sent an Origin header (e.g. http://localhost:5173) not listed in auth.config.trustedOrigins. | Add your exact frontend origin (e.g. trustedOrigins: ["http://localhost:5173", "https://app.example.com"]) without trailing paths. |
| Session cookie not saved in browser during local dev | cookie.secure is true on plain http://localhost or credentials: "include" was omitted. | Use @sea-auth/client (which sets credentials: "include" by default) and keep cookie.secure false on http://localhost (default in development mode). |
| Rate limiter shares one IP bucket for all users behind Nginx/Cloudflare | trustProxy was not enabled on the framework adapter. | Pass { trustProxy: true } to your framework handler/middleware only when deployed behind a reverse proxy that overwrites X-Forwarded-For. |
| CONFIG_COOKIE_INVALID when enabling useHostPrefix: true | __Host- cookies require HTTPS (secure: true), path: "/", and no domain attribute. | Enable useHostPrefix: true only in production HTTPS or set secure: true and omit cookie.domain. |
| 400 SECURITY_OPEN_REDIRECT_BLOCKED on require*Auth({ redirectTo }) | redirectTo points to an external domain not listed in trustedOrigins or starts with //. | Use a relative path such as "/login" or add the target origin explicitly to trustedOrigins. |

## Frequently Asked Questions

- Why server-side sessions instead of JWTs in localStorage? Server-side hashed sessions allow instant revocation across devices and prevent JavaScript XSS exfiltration of HttpOnly cookies.
- Can I use Sea Auth with mobile apps (React Native / iOS / Android) or CLI tools that cannot use cookies? Yes. Set session: { allowBearerToken: true } in SeaAuthConfig and call authClient.setBearerToken(token) on the client.
- Can I use @sea-auth/rbac without sea-auth Core? Yes. @sea-auth/rbac has zero runtime dependencies and works completely standalone or via rbacPlugin().
- Who manages database migrations with Drizzle or Prisma? Your ORM owns migrations (Drizzle Kit or Prisma Migrate). Sea Auth never runs competing SQL migrations on ORM-managed tables.

## Verified Exports & Anti-Hallucination Guardrails

- ONLY import symbols that appear in the Verified Exports list or in https://sea-auth.pages.dev/api-index.json.
- NEVER use subpath imports such as "sea-auth/client", "sea-auth/react", or "sea-auth/adapters/*"; every Sea Auth package exports exclusively from its package root (".").
- NEVER mix Better Auth (`betterAuth()`, `auth.api.getSession`), NextAuth (`NextAuth()`), or Lucia (`new Lucia()`) APIs into Sea Auth code.
- Verified symbols for this page: `SEA_AUTH_VERSION`.
