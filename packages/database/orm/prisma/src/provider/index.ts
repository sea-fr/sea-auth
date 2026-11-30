import type { PrismaProvider } from '../types/index';

export interface PrismaProviderCapabilities {
  readonly provider: PrismaProvider;
  /** SQLite in Prisma stores JSON fields as String; PG/MySQL/MongoDB support native Json objects. */
  readonly nativeJson: boolean;
  /** PostgreSQL, MySQL, and SQLite support Prisma Migrate; MongoDB uses `prisma db push`. */
  readonly supportsPrismaMigrate: boolean;
  /** MongoDB interactive transactions require a replica set. */
  readonly requiresReplicaSetForTransactions: boolean;
  encodeJson(value: unknown): unknown;
}

export function getPrismaProviderCapabilities(
  provider: PrismaProvider
): PrismaProviderCapabilities {
  const nativeJson = provider !== 'sqlite';
  return {
    provider,
    nativeJson,
    supportsPrismaMigrate: provider !== 'mongodb',
    requiresReplicaSetForTransactions: provider === 'mongodb',
    encodeJson(value: unknown): unknown {
      if (value === null || value === undefined) return null;
      return nativeJson ? value : JSON.stringify(value);
    },
  };
}
