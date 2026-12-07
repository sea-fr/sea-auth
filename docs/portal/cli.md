---
title: "Developer CLI (@sea-auth/cli)"
slug: "cli"
category: "Client SDK & CLI"
version: "0.1.0"
canonical_url: "https://sea-auth.pages.dev/docs/cli"
markdown_url: "https://sea-auth.pages.dev/docs/cli.md"
topic_bundle: "https://sea-auth.pages.dev/llms-frontend.txt"
api_index: "https://sea-auth.pages.dev/api-index.json"
package: "@sea-auth/cli"
estimated_tokens: 1247
---
# Developer CLI (@sea-auth/cli)

> Use sea-auth init, generate, migrate, doctor, and info with strict path confinement and unconditional secret redaction.

- **Canonical URL**: https://sea-auth.pages.dev/docs/cli
- **Markdown URL**: https://sea-auth.pages.dev/docs/cli.md
- **Topic Bundle**: https://sea-auth.pages.dev/llms-frontend.txt
- **Category**: Client SDK & CLI
- **Package**: `@sea-auth/cli`
- **Package Contract**: https://sea-auth.pages.dev/packages/cli.md

## Implemented Commands

| Command | Purpose |
| --- | --- |
| sea-auth init | Scaffolds src/auth.ts, src/auth-client.ts, and secret-free .env.example for your chosen framework, DB, and plugins. |
| sea-auth generate | Merge-safely generates Drizzle ORM or Prisma ORM schemas without overwriting custom user models. |
| sea-auth migrate | Exports deterministic SQL migration bundles (PostgreSQL, MySQL, SQLite) or runs live SQLite up/down/status migrations. |
| sea-auth doctor | Audits Node version, installed packages, SEA_AUTH_SECRET entropy, browser secret leaks, HTTPS, and .gitignore (redacted). |
| sea-auth info | Prints workspace versions, detected stack, and strictly redacted environment variables (supports --json). |

```bash
// File: Terminal
npx sea-auth init --framework seakit --db postgres --plugins oauth,rbac
npx sea-auth generate --orm drizzle --provider postgres --out src/db/auth-schema.ts
npx sea-auth migrate --sqlite ./data/auth.db --action up
npx sea-auth doctor
npx sea-auth info --json
```

## Verified Exports & Anti-Hallucination Guardrails

- ONLY import symbols that appear in the Verified Exports list or in https://sea-auth.pages.dev/api-index.json.
- NEVER use subpath imports such as "sea-auth/client", "sea-auth/react", or "sea-auth/adapters/*"; every Sea Auth package exports exclusively from its package root (".").
- NEVER mix Better Auth (`betterAuth()`, `auth.api.getSession`), NextAuth (`NextAuth()`), or Lucia (`new Lucia()`) APIs into Sea Auth code.
- For this topic, install and import directly from `@sea-auth/cli` (v0.1.0).
- Verified symbols for this page: `formatCliHelp`, `formatDoctorReport`, `formatInfoReport`, `isWeakOrPlaceholderSecret`, `parseDoctorArgs`, `parseEnvFile`, `parseGenerateArgs`, `parseInfoArgs`, `parseInitArgs`, `parseMigrateArgs`, `redactConnectionString`, `redactEnvSummary` (+8 more in /api-index.json).

### Verified Runtime Exports from `@sea-auth/cli@0.1.0` (extracted from `.d.ts`)

| Symbol | Kind | Signature |
| --- | --- | --- |
| `formatCliHelp` | `function` | `function formatCliHelp(): string` |
| `formatDoctorReport` | `function` | `function formatDoctorReport(report: DoctorReport): string` |
| `formatInfoReport` | `function` | `function formatInfoReport(report: InfoReport): string` |
| `isWeakOrPlaceholderSecret` | `function` | `function isWeakOrPlaceholderSecret(value: string): boolean` |
| `parseDoctorArgs` | `function` | `function parseDoctorArgs(argv: readonly string[]): DoctorCommandOptions` |
| `parseEnvFile` | `function` | `function parseEnvFile(content: string): Record<string, string>` |
| `parseGenerateArgs` | `function` | `function parseGenerateArgs(argv: readonly string[]): GenerateCommandOptions` |
| `parseInfoArgs` | `function` | `function parseInfoArgs(argv: readonly string[]): InfoCommandOptions` |
| `parseInitArgs` | `function` | `function parseInitArgs(argv: readonly string[]): InitCommandOptions` |
| `parseMigrateArgs` | `function` | `function parseMigrateArgs(argv: readonly string[]): MigrateCommandOptions` |
| `redactConnectionString` | `function` | `function redactConnectionString(raw: string): string` |
| `redactEnvSummary` | `function` | `function redactEnvSummary(env: Readonly<Record<string, string \| undefined>>, keysOfInterest?: readonly string[]): Readonly<Record<string, string>>` |
| `redactSecretValue` | `function` | `function redactSecretValue(value: string \| undefined): string` |
| `resolveSafeOutputPath` | `function` | `function resolveSafeOutputPath(cwd: string, outPath: string): string` |
| `runCli` | `function` | `function runCli(argv: readonly string[], io?: CliIo): Promise<CliRunResult>` |
| `runDoctorCommand` | `function` | `function runDoctorCommand(options?: DoctorCommandOptions): Promise<DoctorReport>` |
| `runGenerateCommand` | `function` | `function runGenerateCommand(options: GenerateCommandOptions): Promise<GenerateCommandResult>` |
| `runInfoCommand` | `function` | `function runInfoCommand(options?: InfoCommandOptions): Promise<InfoReport>` |
| `runInitCommand` | `function` | `function runInitCommand(options?: InitCommandOptions): Promise<InitCommandResult>` |
| `runMigrateCommand` | `function` | `function runMigrateCommand(options: MigrateCommandOptions): Promise<MigrateCommandResult>` |
