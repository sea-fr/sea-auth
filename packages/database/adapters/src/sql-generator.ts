import {
  CORE_TABLES,
  assertSafeSqlIdentifier,
  resolveTableNames,
  type ResolvedTableNames,
  type SchemaColumnDefinition,
  type SchemaColumnType,
  type SchemaTableDefinition,
  type SqlDialect,
  type TableNameOptions,
} from './schema';

export interface MigrationDefinition {
  readonly version: string;
  readonly name: string;
  readonly up: readonly string[];
  readonly down: readonly string[];
}

function quoteId(dialect: SqlDialect, identifier: string): string {
  const safe = assertSafeSqlIdentifier(identifier, 'identifier');
  return dialect === 'mysql' ? `\`${safe}\`` : `"${safe}"`;
}

function mapColumnType(dialect: SqlDialect, colType: SchemaColumnType): string {
  switch (dialect) {
    case 'postgres':
      switch (colType) {
        case 'id':
          return 'VARCHAR(128)';
        case 'string':
          return 'VARCHAR(255)';
        case 'text':
          return 'TEXT';
        case 'boolean':
          return 'BOOLEAN';
        case 'timestamp':
          return 'TIMESTAMPTZ';
        case 'json':
          return 'JSONB';
        case 'integer':
          return 'INTEGER';
      }
      break;
    case 'mysql':
      switch (colType) {
        case 'id':
          return 'VARCHAR(128)';
        case 'string':
          return 'VARCHAR(255)';
        case 'text':
          return 'TEXT';
        case 'boolean':
          return 'TINYINT(1)';
        case 'timestamp':
          return 'DATETIME(3)';
        case 'json':
          return 'JSON';
        case 'integer':
          return 'INT';
      }
      break;
    case 'sqlite':
      switch (colType) {
        case 'id':
        case 'string':
        case 'text':
        case 'timestamp':
        case 'json':
          return 'TEXT';
        case 'boolean':
        case 'integer':
          return 'INTEGER';
      }
      break;
  }
}

function formatDefault(dialect: SqlDialect, value: string | number | boolean): string {
  if (typeof value === 'boolean') {
    if (dialect === 'postgres') return value ? 'TRUE' : 'FALSE';
    return value ? '1' : '0';
  }
  if (typeof value === 'number') {
    return String(value);
  }
  return `'${value.replace(/'/g, "''")}'`;
}

function buildColumnSql(
  dialect: SqlDialect,
  col: SchemaColumnDefinition,
  tables: ResolvedTableNames
): string {
  const parts: string[] = [
    quoteId(dialect, col.name),
    mapColumnType(dialect, col.type),
  ];

  if (col.primaryKey) {
    parts.push('PRIMARY KEY');
  } else {
    if (!col.nullable) {
      parts.push('NOT NULL');
    }
    if (col.unique) {
      parts.push('UNIQUE');
    }
  }

  if (col.defaultValue !== undefined) {
    parts.push(`DEFAULT ${formatDefault(dialect, col.defaultValue)}`);
  }

  if (col.references && dialect !== 'mysql') {
    const targetTable =
      col.references.table === 'users' ? tables.users : tables.sessions;
    const onDelete = col.references.onDelete ? ` ON DELETE ${col.references.onDelete}` : '';
    parts.push(
      `REFERENCES ${quoteId(dialect, targetTable)} (${quoteId(dialect, col.references.column)})${onDelete}`
    );
  }

  return parts.join(' ');
}

function resolveTableNameForDefinition(
  def: SchemaTableDefinition,
  tables: ResolvedTableNames
): string {
  if (def.key === 'users') return tables.users;
  if (def.key === 'sessions') return tables.sessions;
  if (def.key === 'verificationTokens') return tables.verificationTokens;
  if (def.key === 'migrations') return tables.migrations;
  return assertSafeSqlIdentifier(def.defaultName, `table:${def.key}`);
}

/**
 * Generates CREATE TABLE + CREATE INDEX statements for a single table definition.
 */
export function generateCreateTableSql(
  dialect: SqlDialect,
  table: SchemaTableDefinition,
  tables: ResolvedTableNames
): readonly string[] {
  const tableName = resolveTableNameForDefinition(table, tables);
  const columnClauses = table.columns.map((c) => `  ${buildColumnSql(dialect, c, tables)}`);

  // MySQL inline foreign keys must be explicit CONSTRAINT clauses for InnoDB portability
  if (dialect === 'mysql') {
    for (const col of table.columns) {
      if (!col.references) continue;
      const targetTable =
        col.references.table === 'users' ? tables.users : tables.sessions;
      const fkName = assertSafeSqlIdentifier(`fk_${tableName}_${col.name}`.slice(0, 62), 'fkName');
      const onDelete = col.references.onDelete ? ` ON DELETE ${col.references.onDelete}` : '';
      columnClauses.push(
        `  CONSTRAINT ${quoteId(dialect, fkName)} FOREIGN KEY (${quoteId(dialect, col.name)}) REFERENCES ${quoteId(dialect, targetTable)} (${quoteId(dialect, col.references.column)})${onDelete}`
      );
    }
  }

  const engineSuffix =
    dialect === 'mysql' ? ' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci' : '';

  const createTableStmt = [
    `CREATE TABLE IF NOT EXISTS ${quoteId(dialect, tableName)} (`,
    columnClauses.join(',\n'),
    `)${engineSuffix};`,
  ].join('\n');

  const statements: string[] = [createTableStmt];

  if (table.indexes) {
    for (const idx of table.indexes) {
      // Unique single-column constraints already create implicit indexes in Postgres & MySQL
      const isImplicitUnique =
        idx.unique &&
        idx.columns.length === 1 &&
        table.columns.some((c) => c.name === idx.columns[0] && c.unique);
      if (isImplicitUnique && dialect === 'mysql') continue;

      const idxName = assertSafeSqlIdentifier(`${tableName}_${idx.name}`.slice(0, 62), 'indexName');
      const cols = idx.columns.map((c) => quoteId(dialect, c)).join(', ');
      const uniqueSql = idx.unique ? 'UNIQUE ' : '';

      if (dialect === 'mysql') {
        statements.push(
          `CREATE ${uniqueSql}INDEX ${quoteId(dialect, idxName)} ON ${quoteId(dialect, tableName)} (${cols});`
        );
      } else {
        statements.push(
          `CREATE ${uniqueSql}INDEX IF NOT EXISTS ${quoteId(dialect, idxName)} ON ${quoteId(dialect, tableName)} (${cols});`
        );
      }
    }
  }

  return statements;
}

/**
 * Generates the SQL statement to initialize the `schema_migrations` tracking table.
 */
export function generateMigrationsTableSql(
  dialect: SqlDialect,
  tables: ResolvedTableNames
): string {
  const tbl = quoteId(dialect, tables.migrations);
  const tsType = mapColumnType(dialect, 'timestamp');
  const suffix =
    dialect === 'mysql' ? ' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci' : '';
  return [
    `CREATE TABLE IF NOT EXISTS ${tbl} (`,
    `  ${quoteId(dialect, 'version')} VARCHAR(64) PRIMARY KEY,`,
    `  ${quoteId(dialect, 'name')} VARCHAR(255) NOT NULL,`,
    `  ${quoteId(dialect, 'applied_at')} ${tsType} NOT NULL`,
    `)${suffix};`,
  ].join('\n');
}

/**
 * Generates ordered, versioned core SQL migrations for PostgreSQL, SQLite, or MySQL.
 */
export function generateCoreSqlMigrations(
  dialect: SqlDialect,
  options: TableNameOptions = {},
  extraTables: readonly SchemaTableDefinition[] = []
): readonly MigrationDefinition[] {
  const tables = resolveTableNames(options);
  const allTables = [...CORE_TABLES, ...extraTables];

  const upStatements: string[] = [];
  for (const table of allTables) {
    upStatements.push(...generateCreateTableSql(dialect, table, tables));
  }

  const downStatements: string[] = [...allTables]
    .reverse()
    .map((table) => {
      const name = resolveTableNameForDefinition(table, tables);
      return `DROP TABLE IF EXISTS ${quoteId(dialect, name)};`;
    });

  return Object.freeze([
    Object.freeze({
      version: '001_initial_core_auth',
      name: 'Create users, sessions, and verification_tokens tables',
      up: Object.freeze(upStatements),
      down: Object.freeze(downStatements),
    }),
  ]);
}
