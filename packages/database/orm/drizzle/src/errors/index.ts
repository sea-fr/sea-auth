import { SeaAuthDatabaseError, SeaAuthError } from 'sea-auth';
import type { DrizzleProvider } from '../types/index';

interface DriverErrorLike {
  readonly code?: string | number;
  readonly errno?: number;
  readonly errcode?: number;
  readonly sqlState?: string;
  readonly message?: string;
  readonly cause?: unknown;
}

/**
 * Unwraps nested `err.cause` chains (Drizzle v0.33+ wraps driver errors inside `DrizzleQueryError`)
 * up to a bounded depth to classify unique/constraint errors accurately across dialects.
 */
function collectErrorChain(err: unknown, maxDepth = 4): readonly DriverErrorLike[] {
  const chain: DriverErrorLike[] = [];
  let current: unknown = err;
  let depth = 0;

  while (current && typeof current === 'object' && depth < maxDepth) {
    const candidate = current as DriverErrorLike;
    chain.push(candidate);
    current = candidate.cause;
    depth += 1;
  }

  return chain;
}

export function isDrizzleUniqueConstraintError(err: unknown, provider: DrizzleProvider): boolean {
  const chain = collectErrorChain(err);

  for (const item of chain) {
    const code = item.code !== undefined ? String(item.code) : '';
    const msg = item.message ?? '';

    if (provider === 'postgres' && (code === '23505' || item.sqlState === '23505')) {
      return true;
    }

    if (
      provider === 'mysql' &&
      (code === 'ER_DUP_ENTRY' || item.errno === 1062 || code === '1062' || /Duplicate entry/i.test(msg))
    ) {
      return true;
    }

    if (
      provider === 'sqlite' &&
      (code === 'SQLITE_CONSTRAINT_UNIQUE' ||
        code === 'SQLITE_CONSTRAINT_PRIMARYKEY' ||
        item.errcode === 2067 ||
        item.errcode === 1555 ||
        /UNIQUE constraint failed|PRIMARY KEY constraint failed/i.test(msg))
    ) {
      return true;
    }
  }

  return false;
}

export function wrapDrizzleError(
  err: unknown,
  provider: DrizzleProvider,
  context: string
): never {
  if (err instanceof SeaAuthError) {
    throw err;
  }

  if (isDrizzleUniqueConstraintError(err, provider)) {
    throw new SeaAuthDatabaseError(
      'DATABASE_CONFLICT',
      `drizzle(${provider}).${context}: unique constraint violation.`,
      { cause: err }
    );
  }

  throw new SeaAuthDatabaseError(
    'DATABASE_QUERY_FAILED',
    `drizzle(${provider}).${context} failed.`,
    { cause: err }
  );
}
