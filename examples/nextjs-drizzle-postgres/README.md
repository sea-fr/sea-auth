# Sea Auth Starter — Next.js App Router + Drizzle ORM + PostgreSQL + RBAC

Production-ready starter template integrating **Sea Auth** (`sea-auth`) with **Next.js App Router**, **Drizzle ORM** (`@sea-auth/drizzle`), **PostgreSQL** (`pg`), and multi-tenant **RBAC** (`@sea-auth/rbac`).

## Features Included
- Real Data Access Layer (DAL) session verification via `getServerSession()` / `requireServerSession()` (compatible with Next.js 14 & Next.js 15+ async `headers()`).
- Canonical Drizzle PostgreSQL schema (`sea_auth_users`, `sea_auth_sessions`, `sea_auth_accounts`, `sea_auth_verification_tokens`).
- Native `drizzle-orm` transaction support & connection pooling via `pg`.
- Multi-tenant RBAC plugin mounted under `/api/auth/rbac/*`.

## Quick Setup

1. Copy `.env.example` to `.env`:
   ```bash
   cp .env.example .env
   ```
2. Install dependencies:
   ```bash
   npm install
   ```
3. Push Drizzle schema to PostgreSQL:
   ```bash
   npx drizzle-kit push
   ```
4. Start Next.js development server:
   ```bash
   npm run dev
   ```

## Security Notes
- Never trust middleware headers alone (`hasSessionCookie` is an Edge UX hint only). All protected Server Components & Server Actions verify the active session directly against PostgreSQL using `requireServerSession()`.
- Ensure `SEA_AUTH_SECRET` is at least 32 high-entropy characters (`openssl rand -hex 32`).
