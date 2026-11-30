export {
  CORE_TABLES,
  assertSafeSqlIdentifier,
  resolveTableNames,
  type ResolvedTableNames,
  type SchemaColumnDefinition,
  type SchemaColumnType,
  type SchemaIndexDefinition,
  type SchemaTableDefinition,
  type SqlDialect,
  type TableNameOptions,
} from './schema';

export {
  generateCoreSqlMigrations,
  generateCreateTableSql,
  generateMigrationsTableSql,
  type MigrationDefinition,
} from './sql-generator';

export {
  SqlMigrationRunner,
  type AppliedMigrationRecord,
  type MigrationExecutor,
  type MigrationStatus,
} from './migration-runner';

export {
  assertStrictString,
  mapSessionRow,
  mapUserRow,
  mapVerificationTokenRow,
  parseJsonColumn,
  serializeJsonColumn,
  toBoolean,
  toDate,
  toNullableDate,
} from './row-mappers';

export {
  ACCOUNT_DEFAULT_FIELDS,
  SESSION_DEFAULT_FIELDS,
  USER_DEFAULT_FIELDS,
  VERIFICATION_DEFAULT_FIELDS,
  mapCanonicalToExternal,
  mapExternalToAccount,
  mapExternalToSession,
  mapExternalToUser,
  mapExternalToVerification,
  resolveAllFieldMaps,
  resolveModelFieldMap,
  type AccountFieldKey,
  type FieldMap,
  type OrmFieldMappingOptions,
  type ResolvedOrmFieldMaps,
  type SessionFieldKey,
  type UserFieldKey,
  type VerificationFieldKey,
} from './field-mapping';

export {
  generateDrizzleSchema,
  mergeDrizzleSchema,
  type DrizzleSchemaGeneratorOptions,
  type DrizzleSchemaProvider,
  type GeneratedSchemaResult,
  type SchemaMergeOptions,
} from './orm-generators/drizzle-generator';

export {
  generatePrismaSchema,
  mergePrismaSchema,
  validatePrismaSchemaSyntax,
  type GeneratedPrismaSchemaResult,
  type PrismaSchemaGeneratorOptions,
  type PrismaSchemaMergeOptions,
  type PrismaSchemaProvider,
} from './orm-generators/prisma-generator';
