export { drizzleAdapter } from './adapter';

export {
  getDrizzleDialectCapabilities,
  type DrizzleDialectCapabilities,
} from './dialect/index';

export {
  isDrizzleUniqueConstraintError,
  wrapDrizzleError,
} from './errors/index';

export {
  getDrizzleColumn,
  resolveDrizzleMapping,
  type ResolvedDrizzleMapping,
  type ResolvedDrizzleTables,
} from './mapping/index';

export { executeDrizzleTransaction } from './transaction/index';

export {
  generateDrizzleSchema,
  mergeDrizzleSchema,
  type DrizzleSchemaGeneratorOptions,
  type DrizzleSchemaProvider,
  type GeneratedSchemaResult,
  type SchemaMergeOptions,
} from './schema/index';

export type {
  DrizzleAdapterOptions,
  DrizzleDatabaseAdapter,
  DrizzleDbLike,
  DrizzleProvider,
  DrizzleTableLike,
  DrizzleTablesMapping,
} from './types/index';
