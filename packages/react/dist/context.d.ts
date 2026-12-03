import type { ClientSession, ClientUser, SessionSnapshot } from '@sea-auth/client';
import type { SeaAuthContextValue, SeaAuthOrganization, SeaAuthProviderProps } from './types';
export declare function normalizeOrganizationRecord(raw: Record<string, unknown>): SeaAuthOrganization;
export declare function createInitialSessionSnapshot(initialUser?: ClientUser | null, initialSession?: ClientSession | null): SessionSnapshot;
export declare function SeaAuthProvider({ client, children, initialSession, initialUser, initialOrganizations, initialActiveOrganizationId, autoFetch, autoFetchOrganizations, onActiveOrganizationChange, }: SeaAuthProviderProps): import("react").JSX.Element;
export declare function useOptionalSeaAuthContext(): SeaAuthContextValue | null;
export declare function useSeaAuthContext(): SeaAuthContextValue;
//# sourceMappingURL=context.d.ts.map