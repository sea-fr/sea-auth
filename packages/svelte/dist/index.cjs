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
  createOrganizationStore: () => createOrganizationStore,
  createPermissionStore: () => createPermissionStore,
  createSessionStore: () => createSessionStore,
  createSvelteAuth: () => createSvelteAuth,
  createUserStore: () => createUserStore
});
module.exports = __toCommonJS(index_exports);

// src/stores.ts
function toSessionState(snapshot, fallback) {
  if (snapshot.status === "idle" && fallback && (fallback.user !== void 0 || fallback.session !== void 0)) {
    const isAuthenticated = Boolean(fallback.user && fallback.session);
    return Object.freeze({
      status: isAuthenticated ? "authenticated" : "unauthenticated",
      user: fallback.user ?? null,
      session: fallback.session ?? null,
      error: null,
      isPending: false,
      isAuthenticated,
      updatedAt: null
    });
  }
  return Object.freeze({
    status: snapshot.status,
    user: snapshot.user,
    session: snapshot.session,
    error: snapshot.error,
    isPending: snapshot.status === "idle" || snapshot.status === "loading",
    isAuthenticated: snapshot.status === "authenticated" && snapshot.user !== null,
    updatedAt: snapshot.updatedAt
  });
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
function createSessionStore(client, options = {}) {
  const fallback = options.initialUser !== void 0 || options.initialSession !== void 0 ? { user: options.initialUser ?? null, session: options.initialSession ?? null } : void 0;
  let currentState = toSessionState(client.session.getSnapshot(), fallback);
  const subscribers = /* @__PURE__ */ new Set();
  const emit = (next) => {
    currentState = next;
    for (const sub of subscribers) {
      sub(currentState);
    }
  };
  const unsubscribeClient = client.session.subscribe((snapshot) => {
    emit(toSessionState(snapshot, fallback));
  });
  if (options.autoFetch && client.session.getSnapshot().status === "idle") {
    void client.getSession();
  }
  return {
    get current() {
      return currentState;
    },
    subscribe(run) {
      subscribers.add(run);
      run(currentState);
      return () => {
        subscribers.delete(run);
      };
    },
    refresh: () => client.getSession(),
    signIn: (input) => client.signIn(input),
    signUp: (input) => client.signUp(input),
    signOut: () => client.signOut(),
    destroy() {
      unsubscribeClient();
      subscribers.clear();
    }
  };
}
function createUserStore(sessionStore, client) {
  const toUserState = (s) => Object.freeze({
    user: s.user,
    isAuthenticated: s.isAuthenticated,
    isPending: s.isPending,
    error: s.error
  });
  let currentState = toUserState(sessionStore.current);
  const subscribers = /* @__PURE__ */ new Set();
  const unsubSession = sessionStore.subscribe((next) => {
    const mapped = toUserState(next);
    if (mapped.user === currentState.user && mapped.isAuthenticated === currentState.isAuthenticated && mapped.isPending === currentState.isPending && mapped.error === currentState.error) {
      return;
    }
    currentState = mapped;
    for (const sub of subscribers) {
      sub(currentState);
    }
  });
  return {
    get current() {
      return currentState;
    },
    subscribe(run) {
      subscribers.add(run);
      run(currentState);
      return () => {
        subscribers.delete(run);
      };
    },
    updateAccount: (input) => client.updateAccount(input),
    verifyEmail: (input) => client.verifyEmail(input),
    refresh: () => sessionStore.refresh(),
    destroy() {
      unsubSession();
      subscribers.clear();
    }
  };
}
function createOrganizationStore(client, sessionStore, options = {}) {
  const initialOrgs = options.initialOrganizations ?? [];
  const initialActiveId = options.initialActiveOrganizationId !== void 0 ? options.initialActiveOrganizationId : initialOrgs[0]?.id ?? null;
  let currentState = Object.freeze({
    organizations: initialOrgs,
    activeOrganizationId: initialActiveId,
    activeOrganization: initialActiveId !== null ? initialOrgs.find((o) => o.id === initialActiveId) ?? null : null,
    isPending: false,
    error: null
  });
  const subscribers = /* @__PURE__ */ new Set();
  const emit = (patch) => {
    const orgs = patch.organizations ?? currentState.organizations;
    const activeId = patch.activeOrganizationId !== void 0 ? patch.activeOrganizationId : currentState.activeOrganizationId;
    const activeOrg = activeId !== null ? orgs.find((o) => o.id === activeId) ?? null : null;
    currentState = Object.freeze({
      organizations: orgs,
      activeOrganizationId: activeId,
      activeOrganization: activeOrg,
      isPending: patch.isPending ?? currentState.isPending,
      error: patch.error !== void 0 ? patch.error : currentState.error
    });
    for (const sub of subscribers) {
      sub(currentState);
    }
  };
  async function refresh() {
    emit({ isPending: true, error: null });
    const res = await client.rbac.listOrganizations();
    if (res.error) {
      emit({ isPending: false, error: res.error });
      return currentState.organizations;
    }
    const normalized = res.data.organizations.map(normalizeOrganization);
    const nextActive = currentState.activeOrganizationId && normalized.some((o) => o.id === currentState.activeOrganizationId) ? currentState.activeOrganizationId : normalized[0]?.id ?? null;
    emit({
      organizations: normalized,
      activeOrganizationId: nextActive,
      isPending: false,
      error: null
    });
    return normalized;
  }
  let lastUserId = sessionStore.current.user?.id ?? null;
  const unsubSession = sessionStore.subscribe((next) => {
    const nextUserId = next.user?.id ?? null;
    if (nextUserId === lastUserId) return;
    lastUserId = nextUserId;
    if (!nextUserId) {
      emit({ organizations: [], activeOrganizationId: null, isPending: false, error: null });
    } else if (options.autoFetchOrganizations) {
      void refresh();
    }
  });
  if (options.autoFetchOrganizations && sessionStore.current.isAuthenticated) {
    void refresh();
  }
  return {
    get current() {
      return currentState;
    },
    subscribe(run) {
      subscribers.add(run);
      run(currentState);
      return () => {
        subscribers.delete(run);
      };
    },
    refresh,
    setActiveOrganization(organizationId) {
      emit({ activeOrganizationId: organizationId });
    },
    async createOrganization(input) {
      emit({ isPending: true, error: null });
      const res = await client.rbac.createOrganization(input);
      if (res.error) {
        emit({ isPending: false, error: res.error });
        return res;
      }
      const rawOrg = res.data.organization && typeof res.data.organization === "object" ? res.data.organization : res.data;
      const created = normalizeOrganization(rawOrg);
      if (created.id) {
        const merged = [...currentState.organizations.filter((o) => o.id !== created.id), created];
        emit({
          organizations: merged,
          activeOrganizationId: created.id,
          isPending: false,
          error: null
        });
      } else {
        await refresh();
      }
      return res;
    },
    async addMember(input) {
      emit({ isPending: true, error: null });
      const res = await client.rbac.addMember(input);
      emit({ isPending: false, error: res.error ?? null });
      return res;
    },
    async acceptInvitation(input) {
      emit({ isPending: true, error: null });
      const res = await client.rbac.acceptInvitation(input);
      if (res.error) {
        emit({ isPending: false, error: res.error });
        return res;
      }
      await refresh();
      return res;
    },
    destroy() {
      unsubSession();
      subscribers.clear();
    }
  };
}
function createPermissionStore(client, sessionStore, organizationStore, input) {
  const enabled = input.enabled ?? true;
  let currentState = Object.freeze({
    allowed: false,
    isPending: false,
    error: null,
    decision: null
  });
  const subscribers = /* @__PURE__ */ new Set();
  const emit = (next) => {
    currentState = Object.freeze(next);
    for (const sub of subscribers) {
      sub(currentState);
    }
  };
  async function recheck() {
    const user = sessionStore.current.user;
    if (!enabled || !user) {
      emit({ allowed: false, isPending: false, error: null, decision: null });
      return null;
    }
    const effectiveOrgId = input.organizationId ?? organizationStore.current.activeOrganizationId ?? void 0;
    emit({ ...currentState, isPending: true, error: null });
    const res = await client.rbac.check({
      permission: input.permission,
      ...effectiveOrgId !== void 0 ? { organizationId: effectiveOrgId } : {},
      ...input.teamId !== void 0 ? { teamId: input.teamId } : {},
      ...input.resource !== void 0 ? { resource: input.resource } : {}
    });
    if (res.error) {
      emit({
        allowed: false,
        isPending: false,
        error: res.error,
        decision: { allowed: false, reason: res.error.message }
      });
      return null;
    }
    const decision = normalizeDecision(res.data.decision);
    emit({
      allowed: decision.allowed,
      isPending: false,
      error: null,
      decision
    });
    return decision;
  }
  let lastKey = "";
  const maybeRecheck = () => {
    const userId = sessionStore.current.user?.id ?? "";
    const orgId = input.organizationId ?? organizationStore.current.activeOrganizationId ?? "";
    const nextKey = `${userId}::${orgId}`;
    if (nextKey === lastKey) return;
    lastKey = nextKey;
    void recheck();
  };
  const unsubSession = sessionStore.subscribe(() => maybeRecheck());
  const unsubOrg = organizationStore.subscribe(() => maybeRecheck());
  maybeRecheck();
  return {
    get current() {
      return currentState;
    },
    subscribe(run) {
      subscribers.add(run);
      run(currentState);
      return () => {
        subscribers.delete(run);
      };
    },
    recheck,
    destroy() {
      unsubSession();
      unsubOrg();
      subscribers.clear();
    }
  };
}
function createSvelteAuth(client, options = {}) {
  const session = createSessionStore(client, options);
  const user = createUserStore(session, client);
  const organization = createOrganizationStore(client, session, options);
  const trackedPermissions = /* @__PURE__ */ new Set();
  return {
    client,
    session,
    user,
    organization,
    createPermission(input) {
      const store = createPermissionStore(client, session, organization, input);
      trackedPermissions.add(store);
      return store;
    },
    destroy() {
      for (const perm of trackedPermissions) {
        perm.destroy();
      }
      trackedPermissions.clear();
      organization.destroy();
      user.destroy();
      session.destroy();
    }
  };
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  createOrganizationStore,
  createPermissionStore,
  createSessionStore,
  createSvelteAuth,
  createUserStore
});
//# sourceMappingURL=index.cjs.map
