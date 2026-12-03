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
  SEA_AUTH_INJECTION_KEY: () => SEA_AUTH_INJECTION_KEY,
  createSeaAuthPlugin: () => createSeaAuthPlugin,
  createVueSeaAuth: () => createVueSeaAuth,
  provideSeaAuth: () => provideSeaAuth,
  runWithSeaAuth: () => runWithSeaAuth,
  useOrganization: () => useOrganization,
  usePermission: () => usePermission,
  useSeaAuth: () => useSeaAuth,
  useSession: () => useSession,
  useUser: () => useUser
});
module.exports = __toCommonJS(index_exports);

// src/composables.ts
var SEA_AUTH_INJECTION_KEY = /* @__PURE__ */ Symbol("sea-auth");
function createReactiveRef(initialValue) {
  let current = initialValue;
  const listeners = /* @__PURE__ */ new Set();
  return {
    get value() {
      return current;
    },
    subscribe(listener) {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    set(next) {
      if (Object.is(current, next)) return;
      current = next;
      for (const listener of listeners) {
        listener(current);
      }
    },
    clear() {
      listeners.clear();
    }
  };
}
function normalizeOrganization(raw) {
  const roles = Array.isArray(raw.roles) ? raw.roles.filter((r) => typeof r === "string") : [];
  const metadata = raw.metadata && typeof raw.metadata === "object" && !Array.isArray(raw.metadata) ? raw.metadata : {};
  return {
    id: typeof raw.id === "string" ? raw.id : "",
    name: typeof raw.name === "string" ? raw.name : "Workspace",
    slug: typeof raw.slug === "string" ? raw.slug : "",
    roles,
    metadata,
    ...typeof raw.createdAt === "string" ? { createdAt: raw.createdAt } : {}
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
function resolveInitialSnapshot(options) {
  const live = options.client.session.getSnapshot();
  if (live.status === "idle" && (options.initialUser !== void 0 || options.initialSession !== void 0)) {
    const hasAuth = Boolean(options.initialUser && options.initialSession);
    return Object.freeze({
      status: hasAuth ? "authenticated" : "unauthenticated",
      user: options.initialUser ?? null,
      session: options.initialSession ?? null,
      error: null,
      updatedAt: null
    });
  }
  return live;
}
var activeInstanceStack = [];
var defaultGlobalInstance = null;
function createVueSeaAuth(options) {
  const { client } = options;
  const initialSnap = resolveInitialSnapshot(options);
  const initialOrgs = options.initialOrganizations ?? [];
  const initialActiveId = options.initialActiveOrganizationId !== void 0 ? options.initialActiveOrganizationId : initialOrgs[0]?.id ?? null;
  const snapshotRef = createReactiveRef(initialSnap);
  const sessionRef = createReactiveRef(initialSnap.session);
  const userRef = createReactiveRef(initialSnap.user);
  const statusRef = createReactiveRef(initialSnap.status);
  const errorRef = createReactiveRef(initialSnap.error);
  const isPendingRef = createReactiveRef(
    initialSnap.status === "idle" || initialSnap.status === "loading"
  );
  const isAuthenticatedRef = createReactiveRef(
    initialSnap.status === "authenticated" && initialSnap.user !== null
  );
  const organizationsRef = createReactiveRef(initialOrgs);
  const activeOrgIdRef = createReactiveRef(initialActiveId);
  const activeOrgRef = createReactiveRef(
    initialActiveId !== null ? initialOrgs.find((o) => o.id === initialActiveId) ?? null : null
  );
  const orgPendingRef = createReactiveRef(false);
  const orgErrorRef = createReactiveRef(null);
  const syncActiveOrg = (orgs, orgId) => {
    activeOrgIdRef.set(orgId);
    activeOrgRef.set(orgId !== null ? orgs.find((o) => o.id === orgId) ?? null : null);
  };
  async function refreshOrganizations() {
    orgPendingRef.set(true);
    orgErrorRef.set(null);
    const res = await client.rbac.listOrganizations();
    if (res.error) {
      orgPendingRef.set(false);
      orgErrorRef.set(res.error);
      return organizationsRef.value;
    }
    const normalized = res.data.organizations.map(normalizeOrganization);
    organizationsRef.set(normalized);
    const nextActive = activeOrgIdRef.value && normalized.some((o) => o.id === activeOrgIdRef.value) ? activeOrgIdRef.value : normalized[0]?.id ?? null;
    syncActiveOrg(normalized, nextActive);
    orgPendingRef.set(false);
    return normalized;
  }
  let previousUserId = initialSnap.user?.id ?? null;
  const unsubClient = client.session.subscribe((next) => {
    snapshotRef.set(next);
    sessionRef.set(next.session);
    userRef.set(next.user);
    statusRef.set(next.status);
    errorRef.set(next.error);
    isPendingRef.set(next.status === "idle" || next.status === "loading");
    isAuthenticatedRef.set(next.status === "authenticated" && next.user !== null);
    const nextUserId = next.user?.id ?? null;
    if (nextUserId !== previousUserId) {
      previousUserId = nextUserId;
      if (!nextUserId) {
        organizationsRef.set([]);
        syncActiveOrg([], null);
      } else if (options.autoFetchOrganizations) {
        void refreshOrganizations();
      }
    }
  });
  if (options.autoFetch && client.session.getSnapshot().status === "idle") {
    void client.getSession();
  }
  if (options.autoFetchOrganizations && isAuthenticatedRef.value) {
    void refreshOrganizations();
  }
  return {
    client,
    snapshot: snapshotRef,
    session: sessionRef,
    user: userRef,
    status: statusRef,
    error: errorRef,
    isPending: isPendingRef,
    isAuthenticated: isAuthenticatedRef,
    organizations: organizationsRef,
    activeOrganizationId: activeOrgIdRef,
    activeOrganization: activeOrgRef,
    orgPending: orgPendingRef,
    orgError: orgErrorRef,
    refreshSession: () => client.getSession(),
    refreshOrganizations,
    setActiveOrganization(organizationId) {
      syncActiveOrg(organizationsRef.value, organizationId);
    },
    async createOrganization(input) {
      orgPendingRef.set(true);
      orgErrorRef.set(null);
      const res = await client.rbac.createOrganization(input);
      if (res.error) {
        orgPendingRef.set(false);
        orgErrorRef.set(res.error);
        return res;
      }
      const rawOrg = res.data.organization && typeof res.data.organization === "object" ? res.data.organization : res.data;
      const created = normalizeOrganization(rawOrg);
      if (created.id) {
        const merged = [...organizationsRef.value.filter((o) => o.id !== created.id), created];
        organizationsRef.set(merged);
        syncActiveOrg(merged, created.id);
      } else {
        await refreshOrganizations();
      }
      orgPendingRef.set(false);
      return res;
    },
    async addMember(input) {
      orgPendingRef.set(true);
      orgErrorRef.set(null);
      const res = await client.rbac.addMember(input);
      orgPendingRef.set(false);
      orgErrorRef.set(res.error ?? null);
      return res;
    },
    async acceptInvitation(input) {
      orgPendingRef.set(true);
      orgErrorRef.set(null);
      const res = await client.rbac.acceptInvitation(input);
      if (res.error) {
        orgPendingRef.set(false);
        orgErrorRef.set(res.error);
        return res;
      }
      await refreshOrganizations();
      return res;
    },
    destroy() {
      unsubClient();
      snapshotRef.clear();
      sessionRef.clear();
      userRef.clear();
      statusRef.clear();
      errorRef.clear();
      isPendingRef.clear();
      isAuthenticatedRef.clear();
      organizationsRef.clear();
      activeOrgIdRef.clear();
      activeOrgRef.clear();
      orgPendingRef.clear();
      orgErrorRef.clear();
    }
  };
}
function createSeaAuthPlugin(options) {
  const instance = createVueSeaAuth(options);
  return {
    install(app) {
      app.provide(SEA_AUTH_INJECTION_KEY, instance);
      if (app.config) {
        app.config.globalProperties.$seaAuth = instance;
      }
      defaultGlobalInstance = instance;
    }
  };
}
function provideSeaAuth(client, options = {}) {
  const instance = createVueSeaAuth({ ...options, client });
  options.vue?.provide?.(SEA_AUTH_INJECTION_KEY, instance);
  defaultGlobalInstance = instance;
  return instance;
}
function runWithSeaAuth(instance, fn) {
  activeInstanceStack.push(instance);
  try {
    return fn();
  } finally {
    activeInstanceStack.pop();
  }
}
function resolveInstance(override, vueHooks) {
  if (override) {
    if ("snapshot" in override) {
      return override;
    }
    return createVueSeaAuth({ client: override });
  }
  const injected = vueHooks?.inject?.(SEA_AUTH_INJECTION_KEY);
  if (injected) return injected;
  const scoped = activeInstanceStack[activeInstanceStack.length - 1];
  if (scoped) return scoped;
  if (defaultGlobalInstance) return defaultGlobalInstance;
  throw new Error(
    "Sea Auth instance not found. Install createSeaAuthPlugin({ client }) via app.use(), call provideSeaAuth(client), or pass an instance explicitly."
  );
}
function useSeaAuth(override, vueHooks) {
  return resolveInstance(override, vueHooks);
}
function useSession(override, vueHooks) {
  const inst = resolveInstance(override, vueHooks);
  return {
    status: inst.status,
    data: inst.snapshot,
    session: inst.session,
    user: inst.user,
    error: inst.error,
    isPending: inst.isPending,
    isAuthenticated: inst.isAuthenticated,
    refresh: inst.refreshSession,
    signIn: (input) => inst.client.signIn(input),
    signUp: (input) => inst.client.signUp(input),
    signOut: () => inst.client.signOut()
  };
}
function useUser(override, vueHooks) {
  const inst = resolveInstance(override, vueHooks);
  return {
    user: inst.user,
    isAuthenticated: inst.isAuthenticated,
    isPending: inst.isPending,
    error: inst.error,
    updateAccount: (input) => inst.client.updateAccount(input),
    verifyEmail: (input) => inst.client.verifyEmail(input),
    refresh: inst.refreshSession
  };
}
function useOrganization(override, vueHooks) {
  const inst = resolveInstance(override, vueHooks);
  return {
    organizations: inst.organizations,
    activeOrganization: inst.activeOrganization,
    activeOrganizationId: inst.activeOrganizationId,
    isPending: inst.orgPending,
    error: inst.orgError,
    setActiveOrganization: inst.setActiveOrganization,
    refresh: inst.refreshOrganizations,
    createOrganization: inst.createOrganization,
    addMember: inst.addMember,
    acceptInvitation: inst.acceptInvitation
  };
}
function usePermission(input, override, vueHooks) {
  const inst = resolveInstance(override, vueHooks);
  const enabled = input.enabled ?? true;
  const allowedRef = createReactiveRef(false);
  const isPendingRef = createReactiveRef(false);
  const errorRef = createReactiveRef(null);
  const decisionRef = createReactiveRef(null);
  async function recheck() {
    if (!enabled || !inst.user.value) {
      allowedRef.set(false);
      isPendingRef.set(false);
      errorRef.set(null);
      decisionRef.set(null);
      return null;
    }
    const effectiveOrgId = input.organizationId ?? inst.activeOrganizationId.value ?? void 0;
    isPendingRef.set(true);
    errorRef.set(null);
    const res = await inst.client.rbac.check({
      permission: input.permission,
      ...effectiveOrgId !== void 0 ? { organizationId: effectiveOrgId } : {},
      ...input.teamId !== void 0 ? { teamId: input.teamId } : {},
      ...input.resource !== void 0 ? { resource: input.resource } : {}
    });
    if (res.error) {
      allowedRef.set(false);
      isPendingRef.set(false);
      errorRef.set(res.error);
      decisionRef.set({ allowed: false, reason: res.error.message });
      return null;
    }
    const decision = normalizeDecision(res.data.decision);
    allowedRef.set(decision.allowed);
    isPendingRef.set(false);
    decisionRef.set(decision);
    return decision;
  }
  let lastKey = "";
  const maybeRecheck = () => {
    const userId = inst.user.value?.id ?? "";
    const orgId = input.organizationId ?? inst.activeOrganizationId.value ?? "";
    const key = `${userId}::${orgId}`;
    if (key === lastKey) return;
    lastKey = key;
    void recheck();
  };
  const unsubUser = inst.user.subscribe(() => maybeRecheck());
  const unsubOrg = inst.activeOrganizationId.subscribe(() => maybeRecheck());
  maybeRecheck();
  const stop = () => {
    unsubUser();
    unsubOrg();
    allowedRef.clear();
    isPendingRef.clear();
    errorRef.clear();
    decisionRef.clear();
  };
  vueHooks?.onUnmounted?.(stop);
  return {
    allowed: allowedRef,
    isPending: isPendingRef,
    error: errorRef,
    decision: decisionRef,
    recheck,
    stop
  };
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  SEA_AUTH_INJECTION_KEY,
  createSeaAuthPlugin,
  createVueSeaAuth,
  provideSeaAuth,
  runWithSeaAuth,
  useOrganization,
  usePermission,
  useSeaAuth,
  useSession,
  useUser
});
//# sourceMappingURL=index.cjs.map
