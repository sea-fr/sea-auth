import { resolveAllFieldMaps, type ResolvedOrmFieldMaps } from '@sea-auth/adapters';
import { SeaAuthConfigError } from 'sea-auth';
import type {
  PrismaAdapterOptions,
  PrismaClientLike,
  PrismaModelDelegateLike,
} from '../types/index';

export interface ResolvedPrismaModels {
  readonly user: string;
  readonly session: string;
  readonly verification: string;
  readonly account?: string;
  readonly custom: Readonly<Record<string, string>>;
}

export interface ResolvedPrismaMapping {
  readonly models: ResolvedPrismaModels;
  readonly fields: ResolvedOrmFieldMaps;
}

const REQUIRED_DELEGATE_METHODS = [
  'create',
  'findFirst',
  'findMany',
  'update',
  'updateMany',
  'delete',
  'deleteMany',
] as const;

const SAFE_DELEGATE_NAME_REGEX = /^[a-zA-Z_][a-zA-Z0-9_]{0,62}$/;

function assertValidDelegateName(name: string, label: string): string {
  const trimmed = name.trim();
  if (!SAFE_DELEGATE_NAME_REGEX.test(trimmed) || trimmed.startsWith('$')) {
    throw new SeaAuthConfigError(
      'CONFIG_INVALID',
      `Invalid Prisma model delegate name for ${label}: "${name}".`
    );
  }
  return trimmed;
}

export function isPrismaDelegate(value: unknown): value is PrismaModelDelegateLike {
  if (!value || typeof value !== 'object') return false;
  const candidate = value as Record<string, unknown>;
  return REQUIRED_DELEGATE_METHODS.every((method) => typeof candidate[method] === 'function');
}

export function getPrismaDelegate(
  client: PrismaClientLike,
  delegateName: string,
  modelRole: string
): PrismaModelDelegateLike {
  const candidate = client[delegateName];
  if (!isPrismaDelegate(candidate)) {
    throw new SeaAuthConfigError(
      'CONFIG_INVALID',
      `PrismaClient is missing a valid delegate "${delegateName}" for model "${modelRole}". Verify your schema.prisma model names and run \`npx prisma generate\`.`
    );
  }
  return candidate;
}

export function resolvePrismaMapping(
  client: PrismaClientLike,
  options: PrismaAdapterOptions
): ResolvedPrismaMapping {
  const fields = resolveAllFieldMaps(options.fields);
  const userName = assertValidDelegateName(options.models?.user ?? 'user', 'models.user');
  const sessionName = assertValidDelegateName(
    options.models?.session ?? 'session',
    'models.session'
  );
  const verificationName = assertValidDelegateName(
    options.models?.verification ?? 'verification',
    'models.verification'
  );

  // Validate required delegates exist immediately at initialization
  getPrismaDelegate(client, userName, 'user');
  getPrismaDelegate(client, sessionName, 'session');
  getPrismaDelegate(client, verificationName, 'verification');

  let accountName: string | undefined;
  if (options.models?.account !== undefined) {
    accountName = assertValidDelegateName(options.models.account, 'models.account');
    getPrismaDelegate(client, accountName, 'account');
  } else if (isPrismaDelegate(client['account'])) {
    accountName = 'account';
  }

  const custom: Record<string, string> = {};
  if (options.models) {
    for (const [key, delegate] of Object.entries(options.models)) {
      if (
        key !== 'user' &&
        key !== 'session' &&
        key !== 'account' &&
        key !== 'verification' &&
        delegate !== undefined
      ) {
        const safeName = assertValidDelegateName(delegate, `models.${key}`);
        getPrismaDelegate(client, safeName, key);
        custom[key] = safeName;
      }
    }
  }

  return {
    fields,
    models: Object.freeze({
      user: userName,
      session: sessionName,
      verification: verificationName,
      ...(accountName !== undefined ? { account: accountName } : {}),
      custom: Object.freeze(custom),
    }),
  };
}
