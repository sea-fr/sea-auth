# Compatibility Matrix & Benchmarks

## ORM & Database Compatibility Matrix

| Package | ORM Peer Version | PostgreSQL | MySQL | SQLite | MongoDB | Redis |
| --- | --- | :---: | :---: | :---: | :---: | :---: |
| `sea-auth` (Core) | None (ORM-free) | via DAL | via DAL | via DAL | via DAL | via DAL |
| `@sea-auth/postgres` | Native Driver | Yes | - | - | - | via Hybrid |
| `@sea-auth/mysql` | Native Driver | - | Yes | - | - | via Hybrid |
| `@sea-auth/sqlite` | Native Driver | - | - | Yes | - | via Hybrid |
| `@sea-auth/mongodb` | Native Driver | - | - | - | Yes | via Hybrid |
| `@sea-auth/redis` | Native Redis | - | - | - | - | Sessions & Rate Limit |
| `@sea-auth/drizzle` | `drizzle-orm >=0.30.0 <1.0.0` | Yes | Yes | Yes | N/A | via Hybrid |
| `@sea-auth/prisma` | `@prisma/client >=5.0.0 <7.0.0` | Yes | Yes | Yes | Yes | via Hybrid |

## Feature Parity Across Database Layers

| Capability | Native Drivers | `@sea-auth/drizzle` | `@sea-auth/prisma` |
| --- | :---: | :---: | :---: |
| Core Users, Sessions, Verification Tokens | Yes | Yes | Yes |
| Linked `accounts` Repository | Optional (Core DAL) | Yes | Yes |
| Custom Table / Model Names | Prefix / Table map | Full custom tables | Full custom delegates |
| Custom Column / Field Names | Canonical | Full custom field map | Full custom field map |
| Atomic Transactions | Yes (SQL) | Yes (`db.transaction`) | Yes (`$transaction`) |
| Concurrent Replay-Safe Token Consume | Yes | Yes | Yes |
| Normalized `SeaAuthDatabaseError` Codes | Yes | Yes (unwraps `err.cause`) | Yes (`P2002`/`P2025`/`P2034`) |
| Hybrid Redis Session Separation | Yes | Yes | Yes |
| Merge-Safe Schema Generation | Built-in SQL | `generateDrizzleSchema` + CLI | `generatePrismaSchema` + CLI |

## Runtime Support

- **Node.js `>= 20.0.0`** (ESM + CJS dual builds, verified on Node.js `v22.23.5`).
- **Bun**: Compatible with `sea-auth`, `@sea-auth/drizzle`, `@sea-auth/prisma`, and `@sea-auth/sqlite`.
- **Edge / Serverless**: `sea-auth` Core uses Web Crypto + `@noble/hashes` with zero Node.js-only imports; `@sea-auth/drizzle` works with HTTP/serverless drivers (`neon-http`, `@libsql/client`, `sqlite-proxy`).

## Reproducible Adapter Benchmarks

Reproduce locally with:

```bash
npm run build:packages
npm run bench:db
```

Measured on **Node.js `v22.23.5`**, 500 sequential operations per metric against identical `:memory:` `node:sqlite` databases (`scripts/benchmark-adapters.mjs`):

| Adapter | Init (ms) | `user.create` (µs/op) | `user.findByEmail` (µs/op) | `session.findByTokenHash` (µs/op) | `transaction(user.create)` (µs/op) |
| --- | ---: | ---: | ---: | ---: | ---: |
| **Native (`@sea-auth/sqlite`)** | 2.48 ms | 50.3 µs | 28.3 µs | 32.8 µs | 64.1 µs |
| **Drizzle (`@sea-auth/drizzle` + real `drizzle-orm`)** | 6.70 ms | 215.8 µs | 173.9 µs | 159.5 µs | 190.3 µs |
| **Prisma (`@sea-auth/prisma` adapter layer*)** | 1.03 ms | 35.2 µs | 19.2 µs | 38.8 µs | 46.6 µs |

> **Benchmark Transparency Note**: `@sea-auth/sqlite` runs directly on `node:sqlite`; `@sea-auth/drizzle` runs genuine `drizzle-orm` AST query compilation over `drizzle-orm/sqlite-proxy` + `node:sqlite`; `*@sea-auth/prisma` measures the JavaScript adapter/mapping overhead over a `node:sqlite`-backed Prisma v5/v6 delegate engine (production `@prisma/client` adds its native query-engine IPC latency on top of the adapter layer).
