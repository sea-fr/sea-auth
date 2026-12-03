import type {
  AuditCategory,
  AuditLogEntry,
  AuditOutcome,
  AuditQueryFilter,
  AuditSeverity,
  AuditStore,
  SqlAuditExecutor,
} from './types';

function matchesFilter(entry: AuditLogEntry, filter?: AuditQueryFilter): boolean {
  if (!filter) return true;
  if (filter.event !== undefined && entry.event !== filter.event) return false;
  if (filter.category !== undefined && entry.category !== filter.category) return false;
  if (filter.severity !== undefined && entry.severity !== filter.severity) return false;
  if (filter.outcome !== undefined && entry.outcome !== filter.outcome) return false;
  if (filter.actorId !== undefined && entry.actorId !== filter.actorId) return false;
  if (filter.organizationId !== undefined && entry.organizationId !== filter.organizationId) {
    return false;
  }
  if (filter.fromTimestamp !== undefined && entry.timestamp < filter.fromTimestamp) return false;
  if (filter.toTimestamp !== undefined && entry.timestamp > filter.toTimestamp) return false;
  return true;
}

/**
 * Append-only in-memory audit log repository preserving insertion order and chain linkage.
 */
export function createMemoryAuditStore(): AuditStore {
  const entries: AuditLogEntry[] = [];

  return {
    append(entry) {
      entries.push(entry);
    },
    getLastEntry() {
      return entries.length > 0 ? (entries[entries.length - 1] ?? null) : null;
    },
    query(filter) {
      const matched = entries.filter((e) => matchesFilter(e, filter));
      const offset = Math.max(0, filter?.offset ?? 0);
      const limit = filter?.limit !== undefined ? Math.max(1, filter.limit) : matched.length;
      return matched.slice(offset, offset + limit);
    },
    count(filter) {
      if (!filter) return entries.length;
      let total = 0;
      for (const e of entries) {
        if (matchesFilter(e, filter)) total += 1;
      }
      return total;
    },
  };
}

export type AuditSqlDialect = 'postgres' | 'sqlite' | 'mysql';

const IDENTIFIER_REGEX = /^[a-zA-Z_][a-zA-Z0-9_]{0,63}$/;

function assertSafeTableName(name: string): string {
  if (!IDENTIFIER_REGEX.test(name)) {
    throw new Error(`Invalid SQL audit table name: "${name}".`);
  }
  return name;
}

/**
 * Generates SQL DDL for persisting tamper-evident hash-chained Sea Auth audit logs.
 */
export function generateAuditSqlDdl(
  dialect: AuditSqlDialect,
  tableName = 'sea_auth_audit_logs'
): string {
  const safeTable = assertSafeTableName(tableName);
  if (dialect === 'postgres') {
    return `CREATE TABLE IF NOT EXISTS "${safeTable}" (
  "id" TEXT PRIMARY KEY,
  "sequence" INTEGER NOT NULL UNIQUE,
  "previous_hash" TEXT NOT NULL,
  "integrity_hash" TEXT NOT NULL,
  "event" TEXT NOT NULL,
  "category" TEXT NOT NULL,
  "severity" TEXT NOT NULL,
  "outcome" TEXT NOT NULL,
  "timestamp_ms" BIGINT NOT NULL,
  "iso_timestamp" TEXT NOT NULL,
  "actor_id" TEXT,
  "target_id" TEXT,
  "organization_id" TEXT,
  "ip_address" TEXT,
  "metadata_json" TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS "idx_${safeTable}_event_ts" ON "${safeTable}" ("event", "timestamp_ms");
CREATE INDEX IF NOT EXISTS "idx_${safeTable}_actor_ts" ON "${safeTable}" ("actor_id", "timestamp_ms");`;
  }
  if (dialect === 'mysql') {
    return `CREATE TABLE IF NOT EXISTS \`${safeTable}\` (
  \`id\` VARCHAR(64) PRIMARY KEY,
  \`sequence\` INT NOT NULL UNIQUE,
  \`previous_hash\` VARCHAR(128) NOT NULL,
  \`integrity_hash\` VARCHAR(128) NOT NULL,
  \`event\` VARCHAR(128) NOT NULL,
  \`category\` VARCHAR(32) NOT NULL,
  \`severity\` VARCHAR(16) NOT NULL,
  \`outcome\` VARCHAR(16) NOT NULL,
  \`timestamp_ms\` BIGINT NOT NULL,
  \`iso_timestamp\` VARCHAR(40) NOT NULL,
  \`actor_id\` VARCHAR(128) NULL,
  \`target_id\` VARCHAR(128) NULL,
  \`organization_id\` VARCHAR(128) NULL,
  \`ip_address\` VARCHAR(64) NULL,
  \`metadata_json\` TEXT NOT NULL,
  INDEX \`idx_${safeTable}_event_ts\` (\`event\`, \`timestamp_ms\`),
  INDEX \`idx_${safeTable}_actor_ts\` (\`actor_id\`, \`timestamp_ms\`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`;
  }
  return `CREATE TABLE IF NOT EXISTS "${safeTable}" (
  "id" TEXT PRIMARY KEY,
  "sequence" INTEGER NOT NULL UNIQUE,
  "previous_hash" TEXT NOT NULL,
  "integrity_hash" TEXT NOT NULL,
  "event" TEXT NOT NULL,
  "category" TEXT NOT NULL,
  "severity" TEXT NOT NULL,
  "outcome" TEXT NOT NULL,
  "timestamp_ms" INTEGER NOT NULL,
  "iso_timestamp" TEXT NOT NULL,
  "actor_id" TEXT,
  "target_id" TEXT,
  "organization_id" TEXT,
  "ip_address" TEXT,
  "metadata_json" TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS "idx_${safeTable}_event_ts" ON "${safeTable}" ("event", "timestamp_ms");
CREATE INDEX IF NOT EXISTS "idx_${safeTable}_actor_ts" ON "${safeTable}" ("actor_id", "timestamp_ms");`;
}

function mapSqlRow(row: Record<string, unknown>): AuditLogEntry {
  let metadata: Record<string, unknown> = {};
  if (typeof row['metadata_json'] === 'string') {
    try {
      metadata = JSON.parse(row['metadata_json']) as Record<string, unknown>;
    } catch {
      metadata = {};
    }
  }
  return {
    id: String(row['id']),
    sequence: Number(row['sequence']),
    previousHash: String(row['previous_hash']),
    integrityHash: String(row['integrity_hash']),
    event: String(row['event']),
    category: String(row['category']) as AuditCategory,
    severity: String(row['severity']) as AuditSeverity,
    outcome: String(row['outcome']) as AuditOutcome,
    timestamp: Number(row['timestamp_ms']),
    isoTimestamp: String(row['iso_timestamp']),
    ...(typeof row['actor_id'] === 'string' ? { actorId: row['actor_id'] } : {}),
    ...(typeof row['target_id'] === 'string' ? { targetId: row['target_id'] } : {}),
    ...(typeof row['organization_id'] === 'string'
      ? { organizationId: row['organization_id'] }
      : {}),
    ...(typeof row['ip_address'] === 'string' ? { ipAddress: row['ip_address'] } : {}),
    metadata,
  };
}

/**
 * Parameterized SQL database sink implementing `AuditStore` for PostgreSQL, SQLite, D1, libSQL, or MySQL.
 */
export function createSqlAuditStore(
  executor: SqlAuditExecutor,
  dialect: AuditSqlDialect = 'sqlite',
  tableName = 'sea_auth_audit_logs'
): AuditStore {
  const safeTable = assertSafeTableName(tableName);
  const q = (col: string) => (dialect === 'mysql' ? `\`${col}\`` : `"${col}"`);
  const ph = (index: number) => (dialect === 'postgres' ? `$${index}` : '?');
  const tbl = q(safeTable);

  return {
    async append(entry) {
      const cols = [
        'id',
        'sequence',
        'previous_hash',
        'integrity_hash',
        'event',
        'category',
        'severity',
        'outcome',
        'timestamp_ms',
        'iso_timestamp',
        'actor_id',
        'target_id',
        'organization_id',
        'ip_address',
        'metadata_json',
      ];
      const placeholders = cols.map((_, i) => ph(i + 1)).join(', ');
      const sql = `INSERT INTO ${tbl} (${cols.map(q).join(', ')}) VALUES (${placeholders})`;
      await executor.execute(sql, [
        entry.id,
        entry.sequence,
        entry.previousHash,
        entry.integrityHash,
        entry.event,
        entry.category,
        entry.severity,
        entry.outcome,
        entry.timestamp,
        entry.isoTimestamp,
        entry.actorId ?? null,
        entry.targetId ?? null,
        entry.organizationId ?? null,
        entry.ipAddress ?? null,
        JSON.stringify(entry.metadata),
      ]);
    },

    async getLastEntry() {
      const rows = await executor.query(
        `SELECT * FROM ${tbl} ORDER BY ${q('sequence')} DESC LIMIT 1`
      );
      return rows[0] ? mapSqlRow(rows[0]) : null;
    },

    async query(filter) {
      const clauses: string[] = [];
      const params: unknown[] = [];
      const addClause = (col: string, op: string, val: unknown) => {
        params.push(val);
        clauses.push(`${q(col)} ${op} ${ph(params.length)}`);
      };

      if (filter?.event !== undefined) addClause('event', '=', filter.event);
      if (filter?.category !== undefined) addClause('category', '=', filter.category);
      if (filter?.severity !== undefined) addClause('severity', '=', filter.severity);
      if (filter?.outcome !== undefined) addClause('outcome', '=', filter.outcome);
      if (filter?.actorId !== undefined) addClause('actor_id', '=', filter.actorId);
      if (filter?.organizationId !== undefined) {
        addClause('organization_id', '=', filter.organizationId);
      }
      if (filter?.fromTimestamp !== undefined) {
        addClause('timestamp_ms', '>=', filter.fromTimestamp);
      }
      if (filter?.toTimestamp !== undefined) {
        addClause('timestamp_ms', '<=', filter.toTimestamp);
      }

      const where = clauses.length > 0 ? ` WHERE ${clauses.join(' AND ')}` : '';
      let sql = `SELECT * FROM ${tbl}${where} ORDER BY ${q('sequence')} ASC`;
      if (filter?.limit !== undefined) {
        params.push(Math.max(1, Math.min(filter.limit, 1000)));
        sql += ` LIMIT ${ph(params.length)}`;
      }
      if (filter?.offset !== undefined && filter.offset > 0) {
        params.push(filter.offset);
        sql += ` OFFSET ${ph(params.length)}`;
      }
      const rows = await executor.query(sql, params);
      return rows.map(mapSqlRow);
    },

    async count(filter) {
      const all = await this.query({
        ...(filter?.event !== undefined ? { event: filter.event } : {}),
        ...(filter?.category !== undefined ? { category: filter.category } : {}),
        ...(filter?.severity !== undefined ? { severity: filter.severity } : {}),
        ...(filter?.outcome !== undefined ? { outcome: filter.outcome } : {}),
        ...(filter?.actorId !== undefined ? { actorId: filter.actorId } : {}),
        ...(filter?.organizationId !== undefined
          ? { organizationId: filter.organizationId }
          : {}),
        ...(filter?.fromTimestamp !== undefined ? { fromTimestamp: filter.fromTimestamp } : {}),
        ...(filter?.toTimestamp !== undefined ? { toTimestamp: filter.toTimestamp } : {}),
      });
      return all.length;
    },
  };
}
