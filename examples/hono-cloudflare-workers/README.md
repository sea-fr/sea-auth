# Sea Auth Starter — Hono + Cloudflare Workers

Edge-ready starter template integrating **Sea Auth** (`sea-auth`) with **Hono** (`@sea-auth/hono`) on **Cloudflare Workers** using Web Standard `Request`/`Response` primitives.

## Features Included
- Pure Web Standard Hono middleware (`createHonoAuthMiddleware`), route handler (`createHonoAuthHandler`), and route guards (`requireHonoAuth`).
- Compatible with Cloudflare Workers Edge runtime via `nodejs_compat`.
- Zero Node-only framework glue; swaps seamlessly between `createMemoryAdapter()` (local dev) and PostgreSQL/Neon (`@sea-auth/postgres`) or Redis (`@sea-auth/redis`) in production.

## Quick Setup

1. Copy `.env.example` to `.dev.vars`:
   ```bash
   cp .env.example .dev.vars
   ```
2. Install dependencies:
   ```bash
   npm install
   ```
3. Run locally with Wrangler:
   ```bash
   npm run dev
   ```
4. Deploy to Cloudflare Workers:
   ```bash
   npx wrangler secret put SEA_AUTH_SECRET
   npm run deploy
   ```
