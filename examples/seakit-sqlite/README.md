# Sea Auth Starter — Seakit (`@sea/kit`) + Native `node:sqlite` + Passkeys

Zero-external-database starter template integrating **Sea Auth** (`sea-auth`) natively with **Seakit** (`@sea-auth/seakit`), Node.js built-in `node:sqlite` (`@sea-auth/sqlite`), **WebAuthn Passkeys** (`@sea-auth/passkey`), and multi-tenant **RBAC** (`@sea-auth/rbac`).

## Features Included
- Uses Node 22+ built-in `node:sqlite` (`DatabaseSync`) — zero native C++ compiler or external DB required.
- Native `sequence()`-composable `createSeaAuthHandle(auth)` populating `event.locals.{user, session, auth}`.
- Automatic `/api/auth/*` WebAuthn Passkey registration/sign-in & RBAC REST endpoints.
- Automatic `migrations.up()` bootstrap on startup (`sea_auth.db`).

## Quick Setup

1. Copy `.env.example` to `.env`:
   ```bash
   cp .env.example .env
   ```
2. Install dependencies:
   ```bash
   npm install
   ```
3. Run development server (Node >= 22.13):
   ```bash
   npm run dev
   ```
