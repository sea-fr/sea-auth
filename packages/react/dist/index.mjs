// src/context.tsx
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  useSyncExternalStore
} from "react";
import { jsx } from "react/jsx-runtime";
var SeaAuthContext = createContext(null);
function normalizeOrganizationRecord(raw) {
  const rawRoles = Array.isArray(raw.roles) ? raw.roles.filter((role) => typeof role === "string") : [];
  const rawMetadata = raw.metadata && typeof raw.metadata === "object" && !Array.isArray(raw.metadata) ? raw.metadata : {};
  return {
    id: typeof raw.id === "string" ? raw.id : "",
    name: typeof raw.name === "string" ? raw.name : "Workspace",
    slug: typeof raw.slug === "string" ? raw.slug : "",
    roles: rawRoles,
    metadata: rawMetadata,
    ...typeof raw.createdAt === "string" ? { createdAt: raw.createdAt } : {}
  };
}
function createInitialSessionSnapshot(initialUser, initialSession) {
  if (initialUser !== void 0 || initialSession !== void 0) {
    const hasAuth = Boolean(initialUser && initialSession);
    return Object.freeze({
      status: hasAuth ? "authenticated" : "unauthenticated",
      user: initialUser ?? null,
      session: initialSession ?? null,
      error: null,
      updatedAt: null
    });
  }
  return Object.freeze({
    status: "idle",
    user: null,
    session: null,
    error: null,
    updatedAt: null
  });
}
function SeaAuthProvider({
  client,
  children,
  initialSession,
  initialUser,
  initialOrganizations,
  initialActiveOrganizationId,
  autoFetch = true,
  autoFetchOrganizations = false,
  onActiveOrganizationChange
}) {
  const ssrSnapshotRef = useRef(null);
  if (ssrSnapshotRef.current === null) {
    ssrSnapshotRef.current = createInitialSessionSnapshot(initialUser, initialSession);
  }
  const getServerSnapshot = useCallback(() => {
    if (initialUser !== void 0 || initialSession !== void 0) {
      return ssrSnapshotRef.current;
    }
    return client.session.getSnapshot();
  }, [client, initialSession, initialUser]);
  const getClientSnapshot = useCallback(() => {
    const live = client.session.getSnapshot();
    if (live.status === "idle" && (initialUser !== void 0 || initialSession !== void 0)) {
      return ssrSnapshotRef.current;
    }
    return live;
  }, [client, initialSession, initialUser]);
  const snapshot = useSyncExternalStore(
    client.session.subscribe,
    getClientSnapshot,
    getServerSnapshot
  );
  const [organizations, setOrganizations] = useState(
    () => initialOrganizations ?? []
  );
  const [activeOrgId, setActiveOrgId] = useState(() => {
    if (initialActiveOrganizationId !== void 0) {
      return initialActiveOrganizationId;
    }
    return initialOrganizations?.[0]?.id ?? null;
  });
  const [orgPending, setOrgPending] = useState(false);
  const [orgError, setOrgError] = useState(null);
  const setActiveOrganization = useCallback(
    (organizationId) => {
      setActiveOrgId(organizationId);
      if (onActiveOrganizationChange) {
        const match = organizationId === null ? null : organizations.find((org) => org.id === organizationId) ?? null;
        onActiveOrganizationChange(match);
      }
    },
    [onActiveOrganizationChange, organizations]
  );
  const refreshOrganizations = useCallback(async () => {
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
    async (input) => {
      setOrgPending(true);
      setOrgError(null);
      const res = await client.rbac.createOrganization(input);
      if (res.error) {
        setOrgPending(false);
        setOrgError(res.error);
        return res;
      }
      const rawOrg = res.data.organization && typeof res.data.organization === "object" ? res.data.organization : res.data;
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
    async (input) => {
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
    async (input) => {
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
    if (autoFetch && client.session.getSnapshot().status === "idle") {
      void client.getSession();
    }
  }, [autoFetch, client]);
  useEffect(() => {
    if (!autoFetchOrganizations) return;
    if (snapshot.status === "authenticated" && snapshot.user) {
      void refreshOrganizations();
    } else if (snapshot.status === "unauthenticated") {
      setOrganizations([]);
      setActiveOrgId(null);
    }
  }, [autoFetchOrganizations, refreshOrganizations, snapshot.status, snapshot.user]);
  const activeOrganization = useMemo(() => {
    if (!activeOrgId) return null;
    return organizations.find((org) => org.id === activeOrgId) ?? null;
  }, [activeOrgId, organizations]);
  const organizationState = useMemo(
    () => ({
      organizations,
      activeOrganizationId: activeOrgId,
      activeOrganization,
      isPending: orgPending,
      error: orgError
    }),
    [activeOrgId, activeOrganization, orgError, orgPending, organizations]
  );
  const contextValue = useMemo(
    () => ({
      client,
      getServerSnapshot,
      getClientSnapshot,
      organizationState,
      setActiveOrganization,
      refreshOrganizations,
      createOrganization,
      addMember,
      acceptInvitation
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
      setActiveOrganization
    ]
  );
  return /* @__PURE__ */ jsx(SeaAuthContext.Provider, { value: contextValue, children });
}
function useOptionalSeaAuthContext() {
  return useContext(SeaAuthContext);
}
function useSeaAuthContext() {
  const ctx = useContext(SeaAuthContext);
  if (!ctx) {
    throw new Error("Sea Auth hooks must be rendered inside <SeaAuthProvider>.");
  }
  return ctx;
}

// src/hooks.ts
import { useCallback as useCallback2, useEffect as useEffect2, useState as useState2, useSyncExternalStore as useSyncExternalStore2 } from "react";
function useSessionSnapshot() {
  const { client, getClientSnapshot, getServerSnapshot } = useSeaAuthContext();
  return useSyncExternalStore2(
    client.session.subscribe,
    getClientSnapshot,
    getServerSnapshot
  );
}
function useSeaAuth() {
  const ctx = useSeaAuthContext();
  const session = useSessionSnapshot();
  const refreshSession = useCallback2(() => ctx.client.getSession(), [ctx.client]);
  return {
    client: ctx.client,
    session,
    user: session.user,
    isAuthenticated: session.status === "authenticated" && session.user !== null,
    isPending: session.status === "idle" || session.status === "loading",
    activeOrganization: ctx.organizationState.activeOrganization,
    organizations: ctx.organizationState.organizations,
    setActiveOrganization: ctx.setActiveOrganization,
    refreshOrganizations: ctx.refreshOrganizations,
    refreshSession
  };
}
function useSession() {
  const { client } = useSeaAuthContext();
  const snapshot = useSessionSnapshot();
  const refresh = useCallback2(() => client.getSession(), [client]);
  const signIn = useCallback2((input) => client.signIn(input), [client]);
  const signUp = useCallback2((input) => client.signUp(input), [client]);
  const signOut = useCallback2(() => client.signOut(), [client]);
  return {
    status: snapshot.status,
    data: snapshot,
    session: snapshot.session,
    user: snapshot.user,
    error: snapshot.error,
    isPending: snapshot.status === "idle" || snapshot.status === "loading",
    isAuthenticated: snapshot.status === "authenticated" && snapshot.user !== null,
    refresh,
    signIn,
    signUp,
    signOut
  };
}
function useUser() {
  const { client } = useSeaAuthContext();
  const snapshot = useSessionSnapshot();
  const updateAccount = useCallback2(
    (input) => client.updateAccount(input),
    [client]
  );
  const verifyEmail = useCallback2(
    (input) => client.verifyEmail(input),
    [client]
  );
  const refresh = useCallback2(() => client.getSession(), [client]);
  return {
    user: snapshot.user,
    isAuthenticated: snapshot.status === "authenticated" && snapshot.user !== null,
    isPending: snapshot.status === "idle" || snapshot.status === "loading",
    error: snapshot.error,
    updateAccount,
    verifyEmail,
    refresh
  };
}
function useOrganization() {
  const ctx = useSeaAuthContext();
  return {
    organizations: ctx.organizationState.organizations,
    activeOrganization: ctx.organizationState.activeOrganization,
    activeOrganizationId: ctx.organizationState.activeOrganizationId,
    isPending: ctx.organizationState.isPending,
    error: ctx.organizationState.error,
    setActiveOrganization: ctx.setActiveOrganization,
    refresh: ctx.refreshOrganizations,
    createOrganization: ctx.createOrganization,
    addMember: ctx.addMember,
    acceptInvitation: ctx.acceptInvitation
  };
}
function normalizeDecision(raw) {
  return {
    allowed: raw.allowed === true,
    reason: typeof raw.reason === "string" ? raw.reason : raw.allowed === true ? "Allowed" : "Denied",
    ...typeof raw.matchedRole === "string" ? { matchedRole: raw.matchedRole } : {},
    ...typeof raw.matchedPolicy === "string" ? { matchedPolicy: raw.matchedPolicy } : {}
  };
}
function usePermission(input) {
  const ctx = useSeaAuthContext();
  const snapshot = useSessionSnapshot();
  const effectiveOrgId = input.organizationId ?? ctx.organizationState.activeOrganizationId ?? void 0;
  const enabled = input.enabled ?? true;
  const [decision, setDecision] = useState2(null);
  const [isPending, setIsPending] = useState2(false);
  const [error, setError] = useState2(null);
  const recheck = useCallback2(async () => {
    if (!enabled || !snapshot.user) {
      setDecision(null);
      setIsPending(false);
      return null;
    }
    setIsPending(true);
    setError(null);
    const res = await ctx.client.rbac.check({
      permission: input.permission,
      ...effectiveOrgId !== void 0 ? { organizationId: effectiveOrgId } : {},
      ...input.teamId !== void 0 ? { teamId: input.teamId } : {},
      ...input.resource !== void 0 ? { resource: input.resource } : {}
    });
    if (res.error) {
      setError(res.error);
      setDecision({ allowed: false, reason: res.error.message });
      setIsPending(false);
      return null;
    }
    const nextDecision = normalizeDecision(res.data.decision);
    setDecision(nextDecision);
    setIsPending(false);
    return nextDecision;
  }, [
    ctx.client,
    effectiveOrgId,
    enabled,
    input.permission,
    input.resource,
    input.teamId,
    snapshot.user
  ]);
  useEffect2(() => {
    void recheck();
  }, [recheck]);
  return {
    allowed: decision?.allowed === true,
    isPending,
    error,
    decision,
    recheck
  };
}
export {
  SeaAuthProvider,
  createInitialSessionSnapshot,
  normalizeOrganizationRecord,
  useOptionalSeaAuthContext,
  useOrganization,
  usePermission,
  useSeaAuth,
  useSeaAuthContext,
  useSession,
  useUser
};
//# sourceMappingURL=index.mjs.map
