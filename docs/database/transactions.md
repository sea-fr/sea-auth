# Transactions & Atomic Concurrency Guarantees

Authentication flows such as account creation, password reset with session revocation, and single-use verification tokens require atomic guarantees.

## Transactional API (`adapter.transaction`)

Every relational adapter (Native SQL, `@sea-auth/drizzle`, and `@sea-auth/prisma`) implements the same `CoreDatabaseAdapter.transaction()` contract:

```ts
await auth.database.transaction?.(async (tx) => {
  await tx.users.update(userId, { passwordHash: newHash, passwordUpdatedAt: new Date() });
  await tx.sessions.deleteByUserId(userId);
});
```

If any operation inside the callback throws, the transaction rolls back atomically and the original error propagates to the caller.

## Adapter-Specific Behavior

| Adapter | Underlying Mechanism | Behavior When Unavailable |
| --- | --- | --- |
| **Native SQL** (`postgres`, `mysql`, `sqlite`) | Dedicated client/connection `BEGIN` / `COMMIT` / `ROLLBACK` | Atomic on all supported drivers |
| **`@sea-auth/drizzle`** | Native `db.transaction(async (tx) => ...)` | Refuses silent non-transactional fallback; throws `DATABASE_TRANSACTION_FAILED` |
| **`@sea-auth/prisma`** | Interactive `prisma.$transaction(async (tx) => ...)` | Refuses silent non-transactional fallback; forwards `maxWait`/`timeout` options |

### Important Caveats

1. **Synchronous SQLite Drivers in Drizzle (`better-sqlite3`)**:
   Drizzle's synchronous `better-sqlite3` driver rejects `async` callbacks inside `db.transaction()`. `@sea-auth/drizzle` detects this and throws a clear `SeaAuthDatabaseError ('DATABASE_TRANSACTION_FAILED')` rather than silently running queries outside a transaction. Use an async driver (`@libsql/client`, `drizzle-orm/sqlite-proxy`) when async transactions are needed.
2. **MongoDB Transactions in Prisma**:
   MongoDB requires a **replica set** (or MongoDB Atlas cluster) for interactive `$transaction`. On a standalone MongoDB instance, `@sea-auth/prisma` surfaces `DATABASE_TRANSACTION_FAILED` with an explicit replica-set hint.

## Replay-Resistant Verification Token Consumption

Across all adapters — Native, Drizzle, and Prisma — `verificationTokens.consumeByTokenHash(tokenHash, purpose, now)` executes a **single conditional atomic UPDATE**:

- **PostgreSQL & SQLite (Drizzle)**: `UPDATE ... SET consumed_at = $now WHERE token_hash = $h AND purpose = $p AND consumed_at IS NULL AND expires_at > $now RETURNING *`
- **MySQL (Drizzle)**: Same conditional `UPDATE` checking `affectedRows === 1` before reading back the consumed record.
- **Prisma (all 4 providers)**: Conditional `updateMany({ where: { tokenHash, purpose, consumedAt: null, expiresAt: { gt: now } }, data: { consumedAt: now } })` verifying `count === 1`.

Under concurrent replay attacks (e.g., 5 simultaneous requests with the same reset token), strictly **one** request succeeds and all others receive `null`.
