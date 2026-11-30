# `@sea-auth/cli`

Official Sea Auth developer CLI for project scaffolding, merge-safe ORM schema generation, SQL migrations, security diagnostics, and strictly redacted environment inspection.

## Commands

- `sea-auth init --framework <seakit|express|hono|fastify|elysia|nextjs|nuxt|sveltekit|standalone> --db <sqlite|postgres|mysql|mongodb|drizzle|prisma> [--plugins oauth,magic-link,otp,two-factor,passkey,rbac]`
- `sea-auth generate --orm <drizzle|prisma> --provider <postgres|mysql|sqlite|mongodb> [--out <path>] [--mode safe-append|strict|overwrite] [--force]`
- `sea-auth migrate --dialect <postgres|sqlite|mysql> [--action plan|sql|up|down|status] [--out <path>] [--sqlite <file.db>]`
- `sea-auth doctor [--json]`
- `sea-auth info [--json]`

## Security Guarantees

- **Strict Path Confinement**: Every output file path is verified to stay strictly within the working directory (`path.sep` boundary check).
- **Strict Secret Redaction**: `doctor` and `info` never output raw `SEA_AUTH_SECRET`, OAuth client secrets, tokens, or database connection passwords.
- **Secret-Free Scaffolding**: `init` creates `.env.example` placeholders only and never writes real secrets into source files.
