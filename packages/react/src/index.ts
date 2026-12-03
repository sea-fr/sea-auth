export {
  SeaAuthProvider,
  createInitialSessionSnapshot,
  normalizeOrganizationRecord,
  useOptionalSeaAuthContext,
  useSeaAuthContext,
} from './context';

export {
  useOrganization,
  usePermission,
  useSeaAuth,
  useSession,
  useUser,
} from './hooks';

export type {
  OrganizationState,
  PermissionDecision,
  SeaAuthContextValue,
  SeaAuthOrganization,
  SeaAuthProviderProps,
  UseOrganizationResult,
  UsePermissionInput,
  UsePermissionResult,
  UseSeaAuthResult,
  UseSessionResult,
  UseUserResult,
} from './types';
