import { SeaAuthDatabaseError, SeaAuthError } from 'sea-auth';
import type { PrismaProvider } from '../types/index';

interface PrismaErrorLike {
  readonly code?: string;
  readonly message?: string;
  readonly meta?: Record<string, unknown>;
  readonly cause?: unknown;
}

function getPrismaCode(err: unknown): string | undefined {
  if (!err || typeof err !== 'object') return undefined;
  const candidate = err as PrismaErrorLike;
  if (typeof candidate.code === 'string') return candidate.code;
  if (candidate.cause && typeof candidate.cause === 'object') {
    const nested = candidate.cause as PrismaErrorLike;
    if (typeof nested.code === 'string') return nested.code;
  }
  return undefined;
}

export function isPrismaUniqueConstraintError(err: unknown): boolean {
  const code = getPrismaCode(err);
  if (code === 'P2002') return true;
  if (err && typeof err === 'object') {
    const msg = (err as PrismaErrorLike).message ?? '';
    return /Unique constraint failed|E11000 duplicate key/i.test(msg);
  }
  return false;
}

/**
 * Prisma throws `P2025` when `update()` or `delete()` targets a non-existent record,
 * whereas Sea Auth DAL returns `null` / `false`.
 */
export function isPrismaNotFoundError(err: unknown): boolean {
  return getPrismaCode(err) === 'P2025';
}

export function isPrismaTransactionError(err: unknown): boolean {
  const code = getPrismaCode(err);
  if (code === 'P2034' || code === 'P2028') return true;
  if (err && typeof err === 'object') {
    const msg = (err as PrismaErrorLike).message ?? '';
    return /replica set|transaction.*closed|write conflict|deadlock/i.test(msg);
  }
  return false;
}

export function wrapPrismaError(
  err: unknown,
  provider: PrismaProvider,
  context: string
): never {
  if (err instanceof SeaAuthError) {
    throw err;
  }

  if (isPrismaUniqueConstraintError(err)) {
    throw new SeaAuthDatabaseError(
      'DATABASE_CONFLICT',
      `prisma(${provider}).${context}: unique constraint violation (P2002).`,
      { cause: err }
    );
  }

  if (isPrismaTransactionError(err)) {
    const hint =
      provider === 'mongodb'
        ? ' Note: Prisma interactive transactions on MongoDB require a replica set deployment.'
        : '';
    throw new SeaAuthDatabaseError(
      'DATABASE_TRANSACTION_FAILED',
      `prisma(${provider}).${context}: transaction failed.${hint}`,
      { cause: err }
    );
  }

  throw new SeaAuthDatabaseError(
    'DATABASE_QUERY_FAILED',
    `prisma(${provider}).${context} failed.`,
    { cause: err }
  );
}
