export { prismaAdapter } from './adapter';
export {
  isPrismaNotFoundError,
  isPrismaTransactionError,
  isPrismaUniqueConstraintError,
  wrapPrismaError,
} from './errors/index';
export {
  getPrismaDelegate,
  isPrismaDelegate,
  resolvePrismaMapping,
  type ResolvedPrismaMapping,
  type ResolvedPrismaModels,
} from './mapping/index';
export {
  getPrismaProviderCapabilities,
  type PrismaProviderCapabilities,
} from './provider/index';
export { executePrismaTransaction } from './transaction/index';
export type {
  PrismaAdapterOptions,
  PrismaBatchPayload,
  PrismaClientLike,
  PrismaDatabaseAdapter,
  PrismaModelDelegateLike,
  PrismaModelsMapping,
  PrismaProvider,
} from './types/index';
export {
  generatePrismaSchema,
  mergePrismaSchema,
  validatePrismaSchemaSyntax,
  type GeneratedPrismaSchemaResult,
  type PrismaSchemaGeneratorOptions,
  type PrismaSchemaMergeOptions,
  type PrismaSchemaProvider,
} from '@sea-auth/adapters';
