# Sea Auth Starter — Express 5 + Prisma ORM + MySQL + TOTP 2FA

Production starter template integrating **Sea Auth** (`sea-auth`) with **Express**, **Prisma ORM** (`@sea-auth/prisma`), **MySQL**, and **RFC 6238 TOTP Two-Factor Authentication** (`@sea-auth/two-factor`).

## Features Included
- Express middleware (`createExpressAuthMiddleware`), REST auth handler (`createExpressAuthHandler`), and route guards (`requireExpressAuth`).
- Canonical MySQL Prisma schema (`User`, `Session`, `Account`, `Verification`) generated cleanly with `@sea-auth/cli`.
- Interactive Prisma `$transaction` isolation & MySQL `P2002`/`P2025` conflict normalization via `@sea-auth/prisma`.
- TOTP 2FA enrollment, step-replay defense, and single-use hashed backup recovery codes via `@sea-auth/two-factor`.

## Quick Setup

1. Copy `.env.example` to `.env`:
   ```bash
   cp .env.example .env
   ```
2. Install dependencies:
   ```bash
   npm install
   ```
3. Generate Prisma Client & push schema to MySQL:
   ```bash
   npx prisma generate
   npx prisma db push
   ```
4. Run the Express server:
   ```bash
   npm run dev
   ```
