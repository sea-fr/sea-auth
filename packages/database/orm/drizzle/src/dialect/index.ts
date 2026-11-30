import type { DrizzleProvider } from '../types/index';

export interface DrizzleDialectCapabilities {
  readonly provider: DrizzleProvider;
  /** PostgreSQL and SQLite support native RETURNING clauses; MySQL does not. */
  readonly supportsReturning: boolean;
  /** Extracts affected row count from non-RETURNING update/delete results. */
  extractAffectedRows(result: unknown): number;
}

function extractMySqlAffectedRows(result: unknown): number {
  if (Array.isArray(result) && result.length > 0) {
    const header = result[0] as { affectedRows?: number } | undefined;
    if (typeof header?.affectedRows === 'number') return header.affectedRows;
  }
  if (result && typeof result === 'object') {
    const obj = result as { affectedRows?: number; rowsAffected?: number; changes?: number | bigint };
    if (typeof obj.affectedRows === 'number') return obj.affectedRows;
    if (typeof obj.rowsAffected === 'number') return obj.rowsAffected;
    if (typeof obj.changes === 'number') return obj.changes;
    if (typeof obj.changes === 'bigint') return Number(obj.changes);
  }
  return 0;
}

function extractGenericRowCount(result: unknown): number {
  if (Array.isArray(result)) return result.length;
  if (result && typeof result === 'object') {
    const obj = result as {
      rowCount?: number | null;
      changes?: number | bigint;
      rowsAffected?: number;
      affectedRows?: number;
    };
    if (typeof obj.rowCount === 'number') return obj.rowCount;
    if (typeof obj.changes === 'number') return obj.changes;
    if (typeof obj.changes === 'bigint') return Number(obj.changes);
    if (typeof obj.rowsAffected === 'number') return obj.rowsAffected;
    if (typeof obj.affectedRows === 'number') return obj.affectedRows;
  }
  return 0;
}

export function getDrizzleDialectCapabilities(
  provider: DrizzleProvider
): DrizzleDialectCapabilities {
  switch (provider) {
    case 'postgres':
      return {
        provider: 'postgres',
        supportsReturning: true,
        extractAffectedRows: extractGenericRowCount,
      };
    case 'sqlite':
      return {
        provider: 'sqlite',
        supportsReturning: true,
        extractAffectedRows: extractGenericRowCount,
      };
    case 'mysql':
      return {
        provider: 'mysql',
        supportsReturning: false,
        extractAffectedRows: extractMySqlAffectedRows,
      };
  }
}
