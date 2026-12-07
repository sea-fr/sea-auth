# CLAUDE.md — Sea Auth v0.1.0 Guidance

This project uses **Sea Auth** (v0.1.0). Use the token-efficient Markdown endpoints at `https://sea-auth.pages.dev` instead of guessing APIs.

## Quick Lookup Commands (WebFetch / curl)

```bash
# 1. Master index (~2-3k tokens)
curl -s https://sea-auth.pages.dev/llms.txt

# 2. Fetch any single doc page directly as clean Markdown
curl -s -H "Accept: text/markdown" https://sea-auth.pages.dev/docs/quick-start

# 3. Verify exact .d.ts exports of any of the 45 packages
curl -s https://sea-auth.pages.dev/packages/nextjs.md
curl -s https://sea-auth.pages.dev/api-index.json
```

## Topic Bundles (Low Token Budget)

- `https://sea-auth.pages.dev/llms-core.txt`: Core Engine, Setup & Sessions
- `https://sea-auth.pages.dev/llms-db.txt`: Databases, Edge Adapters & ORMs
- `https://sea-auth.pages.dev/llms-frameworks.txt`: Framework Integrations & Starters
- `https://sea-auth.pages.dev/llms-plugins.txt`: Plugins, Enterprise SSO, API Keys & RBAC
- `https://sea-auth.pages.dev/llms-frontend.txt`: Client SDK, Frontend Hooks, UI Kits & CLI
- `https://sea-auth.pages.dev/llms-security.txt`: Security, Full API Reference & Policy

## Non-Negotiable API Rules

- **FORBIDDEN**: `betterAuth(...) / import { betterAuth } from "better-auth"`  
  **USE INSTEAD**: `import { SeaAuth, defineConfig } from "sea-auth"; const auth = SeaAuth(defineConfig({ ... }));`
- **FORBIDDEN**: `NextAuth(...) / import NextAuth from "next-auth"`  
  **USE INSTEAD**: `import { createNextRouteHandler, getServerSession, requireServerSession } from "@sea-auth/nextjs";`
- **FORBIDDEN**: `new Lucia(...) / import { Lucia } from "lucia"`  
  **USE INSTEAD**: `import { SeaAuth } from "sea-auth"; const auth = SeaAuth({ database, secret });`
- **FORBIDDEN**: `import { ... } from "sea-auth/adapters/drizzle" or "sea-auth/client" or "sea-auth/react"`  
  **USE INSTEAD**: `Import from the dedicated scoped package: "@sea-auth/drizzle", "@sea-auth/prisma", "@sea-auth/client", "@sea-auth/react", etc.`
- **FORBIDDEN**: `auth.api.getSession(...) / auth.handler(request)`  
  **USE INSTEAD**: `Use auth.sessions.validate(...) on core, or mount HTTP handlers via @sea-auth/http (createAuthHandler) or your framework package (@sea-auth/nextjs, @sea-auth/hono, @sea-auth/express, etc.).`
- **FORBIDDEN**: `import { useAuth } from "@sea-auth/react"`  
  **USE INSTEAD**: `import { SeaAuthProvider, useSeaAuth, useSession, useUser, useOrganization, usePermission } from "@sea-auth/react";`
- **FORBIDDEN**: `import { createSeaAuthClient } from "@sea-auth/client"`  
  **USE INSTEAD**: `import { createAuthClient, createClientPlugin, unwrapResult } from "@sea-auth/client";`
- **FORBIDDEN**: `bcrypt / scrypt default password hashing or raw plaintext session tokens in DB`  
  **USE INSTEAD**: `Use built-in Argon2idPasswordHasher / createArgon2idHasher from "sea-auth" and keep session.hashVerifier: true.`

- Always keep `session.hashVerifier: true` and Argon2id defaults.
- Every `@sea-auth/*` package only exports from its root entrypoint (`.`).
