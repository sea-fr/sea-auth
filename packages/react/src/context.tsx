import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  useSyncExternalStore,
} from 'react';
import type {
  AuthClientResult,
  ClientSession,
  ClientUser,
  RbacAddMemberInput,
  RbacCreateOrganizationInput,
  SeaAuthClientError,
  SessionSnapshot,
} from '@sea-auth/client';
import type {
  OrganizationState,
  SeaAuthContextValue,
  SeaAuthOrganization,
  SeaAuthProviderProps,
} from './types';

const SeaAuthContext = createContext<SeaAuthContextValue | null>(null);

export function normalizeOrganizationRecord(raw: Record<string, unknown>): SeaAuthOrganization {
  const rawRoles = Array.isArray(raw.roles)
    ? raw.roles.filter((role): role is string => typeof role === 'string')
    : [];
  const rawMetadata =
    raw.metadata && typeof raw.metadata === 'object' && !Array.isArray(raw.metadata)
      ? (raw.metadata as Readonly<Record<string, unknown>>)
      : {};

  return {
    id: typeof raw.id === 'string' ? raw.id : '',
    name: typeof raw.name === 'string' ? raw.name : 'Workspace',
    slug: typeof raw.slug === 'string' ? raw.slug : '',
    roles: rawRoles,
    metadata: rawMetadata,
    ...(typeof raw.createdAt === 'string' ? { createdAt: raw.createdAt } : {}),
  };
}

export function createInitialSessionSnapshot(
  initialUser?: ClientUser | null,
  initialSession?: ClientSession | null
): SessionSnapshot {
  if (initialUser !== undefined || initialSession !== undefined) {
    const hasAuth = Boolean(initialUser && initialSession);
    return Object.freeze({
      status: hasAuth ? 'authenticated' : 'unauthenticated',
      user: initialUser ?? null,
      session: initialSession ?? null,
      error: null,
      updatedAt: null,
    });
  }
  return Object.freeze({
    status: 'idle',
    user: null,
    session: null,
    error: null,
    updatedAt: null,
  });
}

export function SeaAuthProvider({
  client,
  children,
  initialSession,
  initialUser,
  initialOrganizations,
  initialActiveOrganizationId,
  autoFetch = true,
  autoFetchOrganizations = false,
  onActiveOrganizationChange,
}: SeaAuthProviderProps) {
  const ssrSnapshotRef = useRef<SessionSnapshot | null>(null);
  if (ssrSnapshotRef.current === null) {
    ssrSnapshotRef.current = createInitialSessionSnapshot(initialUser, initialSession);
  }

  const getServerSnapshot = useCallback((): SessionSnapshot => {
    if (initialUser !== undefined || initialSession !== undefined) {
      return ssrSnapshotRef.current!;
    }
    return client.session.getSnapshot();
  }, [client, initialSession, initialUser]);

  const getClientSnapshot = useCallback((): SessionSnapshot => {
    const live = client.session.getSnapshot();
    if (live.status === 'idle' && (initialUser !== undefined || initialSession !== undefined)) {
      return ssrSnapshotRef.current!;
    }
    return live;
  }, [client, initialSession, initialUser]);

  const snapshot = useSyncExternalStore(
    client.session.subscribe,
    getClientSnapshot,
    getServerSnapshot
  );

  const [organizations, setOrganizations] = useState<readonly SeaAuthOrganization[]>(
    () => initialOrganizations ?? []
  );
  const [activeOrgId, setActiveOrgId] = useState<string | null>(() => {
    if (initialActiveOrganizationId !== undefined) {
      return initialActiveOrganizationId;
    }
    return initialOrganizations?.[0]?.id ?? null;
  });
  const [orgPending, setOrgPending] = useState(false);
  const [orgError, setOrgError] = useState<SeaAuthClientError | null>(null);

  const setActiveOrganization = useCallback(
    (organizationId: string | null) => {
      setActiveOrgId(organizationId);
      if (onActiveOrganizationChange) {
        const match =
          organizationId === null
            ? null
            : organizations.find((org) => org.id === organizationId) ?? null;
        onActiveOrganizationChange(match);
      }
    },
    [onActiveOrganizationChange, organizations]
  );

  const refreshOrganizations = useCallback(async (): Promise<readonly SeaAuthOrganization[]> => {
    setOrgPending(true);
    setOrgError(null);
    const res = await client.rbac.listOrganizations();
    if (res.error) {
      setOrgPending(false);
      setOrgError(res.error);
      return organizations;
    }

    const normalized = res.data.organizations.map(normalizeOrganizationRecord);
    setOrganizations(normalized);
    setActiveOrgId((current) => {
      if (current && normalized.some((org) => org.id === current)) {
        return current;
      }
      return normalized[0]?.id ?? null;
    });
    setOrgPending(false);
    return normalized;
  }, [client, organizations]);

  const createOrganization = useCallback(
    async (
      input: RbacCreateOrganizationInput
    ): Promise<AuthClientResult<Record<string, unknown>>> => {
      setOrgPending(true);
      setOrgError(null);
      const res = await client.rbac.createOrganization(input);
      if (res.error) {
        setOrgPending(false);
        setOrgError(res.error);
        return res;
      }

      const rawOrg =
        res.data.organization && typeof res.data.organization === 'object'
          ? (res.data.organization as Record<string, unknown>)
          : res.data;
      const created = normalizeOrganizationRecord(rawOrg);
      if (created.id) {
        setOrganizations((prev) => {
          const withoutDup = prev.filter((item) => item.id !== created.id);
          return [...withoutDup, created];
        });
        setActiveOrgId(created.id);
        onActiveOrganizationChange?.(created);
      } else {
        await refreshOrganizations();
      }
      setOrgPending(false);
      return res;
    },
    [client, onActiveOrganizationChange, refreshOrganizations]
  );

  const addMember = useCallback(
    async (input: RbacAddMemberInput): Promise<AuthClientResult<Record<string, unknown>>> => {
      setOrgPending(true);
      setOrgError(null);
      const res = await client.rbac.addMember(input);
      setOrgPending(false);
      if (res.error) {
        setOrgError(res.error);
      }
      return res;
    },
    [client]
  );

  const acceptInvitation = useCallback(
    async (input: {
      readonly token: string;
    }): Promise<AuthClientResult<Record<string, unknown>>> => {
      setOrgPending(true);
      setOrgError(null);
      const res = await client.rbac.acceptInvitation(input);
      if (res.error) {
        setOrgPending(false);
        setOrgError(res.error);
        return res;
      }
      await refreshOrganizations();
      return res;
    },
    [client, refreshOrganizations]
  );

  useEffect(() => {
    if (autoFetch && client.session.getSnapshot().status === 'idle') {
      void client.getSession();
    }
  }, [autoFetch, client]);

  useEffect(() => {
    if (!autoFetchOrganizations) return;
    if (snapshot.status === 'authenticated' && snapshot.user) {
      void refreshOrganizations();
    } else if (snapshot.status === 'unauthenticated') {
      setOrganizations([]);
      setActiveOrgId(null);
    }
  }, [autoFetchOrganizations, refreshOrganizations, snapshot.status, snapshot.user]);

  const activeOrganization = useMemo(() => {
    if (!activeOrgId) return null;
    return organizations.find((org) => org.id === activeOrgId) ?? null;
  }, [activeOrgId, organizations]);

  const organizationState: OrganizationState = useMemo(
    () => ({
      organizations,
      activeOrganizationId: activeOrgId,
      activeOrganization,
      isPending: orgPending,
      error: orgError,
    }),
    [activeOrgId, activeOrganization, orgError, orgPending, organizations]
  );

  const contextValue: SeaAuthContextValue = useMemo(
    () => ({
      client,
      getServerSnapshot,
      getClientSnapshot,
      organizationState,
      setActiveOrganization,
      refreshOrganizations,
      createOrganization,
      addMember,
      acceptInvitation,
    }),
    [
      acceptInvitation,
      addMember,
      client,
      createOrganization,
      getClientSnapshot,
      getServerSnapshot,
      organizationState,
      refreshOrganizations,
      setActiveOrganization,
    ]
  );

  return <SeaAuthContext.Provider value={contextValue}>{children}</SeaAuthContext.Provider>;
}

export function useOptionalSeaAuthContext(): SeaAuthContextValue | null {
  return useContext(SeaAuthContext);
}

export function useSeaAuthContext(): SeaAuthContextValue {
  const ctx = useContext(SeaAuthContext);
  if (!ctx) {
    throw new Error('Sea Auth hooks must be rendered inside <SeaAuthProvider>.');
  }
  return ctx;
}
