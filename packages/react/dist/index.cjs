"use strict";
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// src/index.ts
var index_exports = {};
__export(index_exports, {
  SeaAuthProvider: () => SeaAuthProvider,
  createInitialSessionSnapshot: () => createInitialSessionSnapshot,
  normalizeOrganizationRecord: () => normalizeOrganizationRecord,
  useOptionalSeaAuthContext: () => useOptionalSeaAuthContext,
  useOrganization: () => useOrganization,
  usePermission: () => usePermission,
  useSeaAuth: () => useSeaAuth,
  useSeaAuthContext: () => useSeaAuthContext,
  useSession: () => useSession,
  useUser: () => useUser
});
module.exports = __toCommonJS(index_exports);

// src/context.tsx
var import_react = require("react");
var import_jsx_runtime = require("react/jsx-runtime");
var SeaAuthContext = (0, import_react.createContext)(null);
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
  const ssrSnapshotRef = (0, import_react.useRef)(null);
  if (ssrSnapshotRef.current === null) {
    ssrSnapshotRef.current = createInitialSessionSnapshot(initialUser, initialSession);
  }
  const getServerSnapshot = (0, import_react.useCallback)(() => {
    if (initialUser !== void 0 || initialSession !== void 0) {
      return ssrSnapshotRef.current;
    }
    return client.session.getSnapshot();
  }, [client, initialSession, initialUser]);
  const getClientSnapshot = (0, import_react.useCallback)(() => {
    const live = client.session.getSnapshot();
    if (live.status === "idle" && (initialUser !== void 0 || initialSession !== void 0)) {
      return ssrSnapshotRef.current;
    }
    return live;
  }, [client, initialSession, initialUser]);
  const snapshot = (0, import_react.useSyncExternalStore)(
    client.session.subscribe,
    getClientSnapshot,
    getServerSnapshot
  );
  const [organizations, setOrganizations] = (0, import_react.useState)(
    () => initialOrganizations ?? []
  );
  const [activeOrgId, setActiveOrgId] = (0, import_react.useState)(() => {
    if (initialActiveOrganizationId !== void 0) {
      return initialActiveOrganizationId;
    }
    return initialOrganizations?.[0]?.id ?? null;
  });
  const [orgPending, setOrgPending] = (0, import_react.useState)(false);
  const [orgError, setOrgError] = (0, import_react.useState)(null);
  const setActiveOrganization = (0, import_react.useCallback)(
    (organizationId) => {
      setActiveOrgId(organizationId);
      if (onActiveOrganizationChange) {
        const match = organizationId === null ? null : organizations.find((org) => org.id === organizationId) ?? null;
        onActiveOrganizationChange(match);
      }
    },
    [onActiveOrganizationChange, organizations]
  );
  const refreshOrganizations = (0, import_react.useCallback)(async () => {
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
  const createOrganization = (0, import_react.useCallback)(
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
  const addMember = (0, import_react.useCallback)(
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
  const acceptInvitation = (0, import_react.useCallback)(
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
  (0, import_react.useEffect)(() => {
    if (autoFetch && client.session.getSnapshot().status === "idle") {
      void client.getSession();
    }
  }, [autoFetch, client]);
  (0, import_react.useEffect)(() => {
    if (!autoFetchOrganizations) return;
    if (snapshot.status === "authenticated" && snapshot.user) {
      void refreshOrganizations();
    } else if (snapshot.status === "unauthenticated") {
      setOrganizations([]);
      setActiveOrgId(null);
    }
  }, [autoFetchOrganizations, refreshOrganizations, snapshot.status, snapshot.user]);
  const activeOrganization = (0, import_react.useMemo)(() => {
    if (!activeOrgId) return null;
    return organizations.find((org) => org.id === activeOrgId) ?? null;
  }, [activeOrgId, organizations]);
  const organizationState = (0, import_react.useMemo)(
    () => ({
      organizations,
      activeOrganizationId: activeOrgId,
      activeOrganization,
      isPending: orgPending,
      error: orgError
    }),
    [activeOrgId, activeOrganization, orgError, orgPending, organizations]
  );
  const contextValue = (0, import_react.useMemo)(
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
  return /* @__PURE__ */ (0, import_jsx_runtime.jsx)(SeaAuthContext.Provider, { value: contextValue, children });
}
function useOptionalSeaAuthContext() {
  return (0, import_react.useContext)(SeaAuthContext);
}
function useSeaAuthContext() {
  const ctx = (0, import_react.useContext)(SeaAuthContext);
  if (!ctx) {
    throw new Error("Sea Auth hooks must be rendered inside <SeaAuthProvider>.");
  }
  return ctx;
}

// src/hooks.ts
var import_react2 = require("react");
function useSessionSnapshot() {
  const { client, getClientSnapshot, getServerSnapshot } = useSeaAuthContext();
  return (0, import_react2.useSyncExternalStore)(
    client.session.subscribe,
    getClientSnapshot,
    getServerSnapshot
  );
}
function useSeaAuth() {
  const ctx = useSeaAuthContext();
  const session = useSessionSnapshot();
  const refreshSession = (0, import_react2.useCallback)(() => ctx.client.getSession(), [ctx.client]);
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
  const refresh = (0, import_react2.useCallback)(() => client.getSession(), [client]);
  const signIn = (0, import_react2.useCallback)((input) => client.signIn(input), [client]);
  const signUp = (0, import_react2.useCallback)((input) => client.signUp(input), [client]);
  const signOut = (0, import_react2.useCallback)(() => client.signOut(), [client]);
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
  const updateAccount = (0, import_react2.useCallback)(
    (input) => client.updateAccount(input),
    [client]
  );
  const verifyEmail = (0, import_react2.useCallback)(
    (input) => client.verifyEmail(input),
    [client]
  );
  const refresh = (0, import_react2.useCallback)(() => client.getSession(), [client]);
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
  const [decision, setDecision] = (0, import_react2.useState)(null);
  const [isPending, setIsPending] = (0, import_react2.useState)(false);
  const [error, setError] = (0, import_react2.useState)(null);
  const recheck = (0, import_react2.useCallback)(async () => {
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
  (0, import_react2.useEffect)(() => {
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
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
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
});
//# sourceMappingURL=index.cjs.map
