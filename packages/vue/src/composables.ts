import type {
  AuthClientResult,
  RbacAddMemberInput,
  RbacCreateOrganizationInput,
  SeaAuthClient,
  SeaAuthClientError,
  SessionSnapshot,
  SignInInput,
  SignUpInput,
  UpdateAccountInput,
} from '@sea-auth/client';
import type {
  SeaAuthReactiveRef,
  VueAppLike,
  VueOrganizationRecord,
  VuePermissionDecision,
  VuePermissionInput,
  VuePluginLike,
  VueRuntimeHooks,
  VueSeaAuthInstance,
  VueSeaAuthOptions,
  VueUseOrganizationResult,
  VueUsePermissionResult,
  VueUseSessionResult,
  VueUseUserResult,
} from './types';

export const SEA_AUTH_INJECTION_KEY: unique symbol = Symbol('sea-auth');

interface MutableReactiveRef<T> extends SeaAuthReactiveRef<T> {
  set(next: T): void;
  clear(): void;
}

function createReactiveRef<T>(initialValue: T): MutableReactiveRef<T> {
  let current = initialValue;
  const listeners = new Set<(value: T) => void>();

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
    },
  };
}

function normalizeOrganization(raw: Record<string, unknown>): VueOrganizationRecord {
  const roles = Array.isArray(raw.roles)
    ? raw.roles.filter((r): r is string => typeof r === 'string')
    : [];
  const metadata =
    raw.metadata && typeof raw.metadata === 'object' && !Array.isArray(raw.metadata)
      ? (raw.metadata as Readonly<Record<string, unknown>>)
      : {};
  return {
    id: typeof raw.id === 'string' ? raw.id : '',
    name: typeof raw.name === 'string' ? raw.name : 'Workspace',
    slug: typeof raw.slug === 'string' ? raw.slug : '',
    roles,
    metadata,
    ...(typeof raw.createdAt === 'string' ? { createdAt: raw.createdAt } : {}),
  };
}

function normalizeDecision(raw: Record<string, unknown>): VuePermissionDecision {
  return {
    allowed: raw.allowed === true,
    reason: typeof raw.reason === 'string' ? raw.reason : raw.allowed === true ? 'Allowed' : 'Denied',
    ...(typeof raw.matchedRole === 'string' ? { matchedRole: raw.matchedRole } : {}),
    ...(typeof raw.matchedPolicy === 'string' ? { matchedPolicy: raw.matchedPolicy } : {}),
  };
}

function resolveInitialSnapshot(options: VueSeaAuthOptions): SessionSnapshot {
  const live = options.client.session.getSnapshot();
  if (
    live.status === 'idle' &&
    (options.initialUser !== undefined || options.initialSession !== undefined)
  ) {
    const hasAuth = Boolean(options.initialUser && options.initialSession);
    return Object.freeze({
      status: hasAuth ? 'authenticated' : 'unauthenticated',
      user: options.initialUser ?? null,
      session: options.initialSession ?? null,
      error: null,
      updatedAt: null,
    });
  }
  return live;
}

const activeInstanceStack: VueSeaAuthInstance[] = [];
let defaultGlobalInstance: VueSeaAuthInstance | null = null;

/**
 * Creates a Vue reactive Sea Auth instance backing all composables (`useSession`, `useUser`, `useOrganization`, `usePermission`).
 */
export function createVueSeaAuth(options: VueSeaAuthOptions): VueSeaAuthInstance {
  const { client } = options;
  const initialSnap = resolveInitialSnapshot(options);
  const initialOrgs = options.initialOrganizations ?? [];
  const initialActiveId =
    options.initialActiveOrganizationId !== undefined
      ? options.initialActiveOrganizationId
      : initialOrgs[0]?.id ?? null;

  const snapshotRef = createReactiveRef<SessionSnapshot>(initialSnap);
  const sessionRef = createReactiveRef(initialSnap.session);
  const userRef = createReactiveRef(initialSnap.user);
  const statusRef = createReactiveRef(initialSnap.status);
  const errorRef = createReactiveRef<SeaAuthClientError | null>(initialSnap.error);
  const isPendingRef = createReactiveRef(
    initialSnap.status === 'idle' || initialSnap.status === 'loading'
  );
  const isAuthenticatedRef = createReactiveRef(
    initialSnap.status === 'authenticated' && initialSnap.user !== null
  );

  const organizationsRef = createReactiveRef<readonly VueOrganizationRecord[]>(initialOrgs);
  const activeOrgIdRef = createReactiveRef<string | null>(initialActiveId);
  const activeOrgRef = createReactiveRef<VueOrganizationRecord | null>(
    initialActiveId !== null ? initialOrgs.find((o) => o.id === initialActiveId) ?? null : null
  );
  const orgPendingRef = createReactiveRef(false);
  const orgErrorRef = createReactiveRef<SeaAuthClientError | null>(null);

  const syncActiveOrg = (orgs: readonly VueOrganizationRecord[], orgId: string | null) => {
    activeOrgIdRef.set(orgId);
    activeOrgRef.set(orgId !== null ? orgs.find((o) => o.id === orgId) ?? null : null);
  };

  async function refreshOrganizations(): Promise<readonly VueOrganizationRecord[]> {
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
    const nextActive =
      activeOrgIdRef.value && normalized.some((o) => o.id === activeOrgIdRef.value)
        ? activeOrgIdRef.value
        : normalized[0]?.id ?? null;
    syncActiveOrg(normalized, nextActive);
    orgPendingRef.set(false);
    return normalized;
  }

  let previousUserId: string | null = initialSnap.user?.id ?? null;
  const unsubClient = client.session.subscribe((next) => {
    snapshotRef.set(next);
    sessionRef.set(next.session);
    userRef.set(next.user);
    statusRef.set(next.status);
    errorRef.set(next.error);
    isPendingRef.set(next.status === 'idle' || next.status === 'loading');
    isAuthenticatedRef.set(next.status === 'authenticated' && next.user !== null);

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

  if (options.autoFetch && client.session.getSnapshot().status === 'idle') {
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
    setActiveOrganization(organizationId: string | null) {
      syncActiveOrg(organizationsRef.value, organizationId);
    },
    async createOrganization(
      input: RbacCreateOrganizationInput
    ): Promise<AuthClientResult<Record<string, unknown>>> {
      orgPendingRef.set(true);
      orgErrorRef.set(null);
      const res = await client.rbac.createOrganization(input);
      if (res.error) {
        orgPendingRef.set(false);
        orgErrorRef.set(res.error);
        return res;
      }
      const rawOrg =
        res.data.organization && typeof res.data.organization === 'object'
          ? (res.data.organization as Record<string, unknown>)
          : res.data;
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
    async addMember(input: RbacAddMemberInput) {
      orgPendingRef.set(true);
      orgErrorRef.set(null);
      const res = await client.rbac.addMember(input);
      orgPendingRef.set(false);
      orgErrorRef.set(res.error ?? null);
      return res;
    },
    async acceptInvitation(input: { readonly token: string }) {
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
    },
  };
}

/**
 * Vue 3 `app.use()` plugin installer that registers `SEA_AUTH_INJECTION_KEY` and `$seaAuth`.
 */
export function createSeaAuthPlugin(options: VueSeaAuthOptions): VuePluginLike {
  const instance = createVueSeaAuth(options);
  return {
    install(app: VueAppLike) {
      app.provide(SEA_AUTH_INJECTION_KEY, instance);
      if (app.config) {
        app.config.globalProperties.$seaAuth = instance;
      }
      defaultGlobalInstance = instance;
    },
  };
}

/**
 * Provides a Sea Auth instance inside Vue `setup()`, Nuxt plugins, or SSR setup scopes.
 */
export function provideSeaAuth(
  client: SeaAuthClient,
  options: Omit<VueSeaAuthOptions, 'client'> = {}
): VueSeaAuthInstance {
  const instance = createVueSeaAuth({ ...options, client });
  options.vue?.provide?.(SEA_AUTH_INJECTION_KEY, instance);
  defaultGlobalInstance = instance;
  return instance;
}

/**
 * Runs a function with a scoped `VueSeaAuthInstance` (ideal for SSR requests and unit tests).
 */
export function runWithSeaAuth<T>(instance: VueSeaAuthInstance, fn: () => T): T {
  activeInstanceStack.push(instance);
  try {
    return fn();
  } finally {
    activeInstanceStack.pop();
  }
}

function resolveInstance(
  override?: VueSeaAuthInstance | SeaAuthClient,
  vueHooks?: VueRuntimeHooks
): VueSeaAuthInstance {
  if (override) {
    if ('snapshot' in override) {
      return override;
    }
    return createVueSeaAuth({ client: override });
  }
  const injected = vueHooks?.inject?.<VueSeaAuthInstance>(SEA_AUTH_INJECTION_KEY);
  if (injected) return injected;

  const scoped = activeInstanceStack[activeInstanceStack.length - 1];
  if (scoped) return scoped;

  if (defaultGlobalInstance) return defaultGlobalInstance;

  throw new Error(
    'Sea Auth instance not found. Install createSeaAuthPlugin({ client }) via app.use(), call provideSeaAuth(client), or pass an instance explicitly.'
  );
}

export function useSeaAuth(
  override?: VueSeaAuthInstance | SeaAuthClient,
  vueHooks?: VueRuntimeHooks
): VueSeaAuthInstance {
  return resolveInstance(override, vueHooks);
}

export function useSession(
  override?: VueSeaAuthInstance | SeaAuthClient,
  vueHooks?: VueRuntimeHooks
): VueUseSessionResult {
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
    signIn: (input: SignInInput) => inst.client.signIn(input),
    signUp: (input: SignUpInput) => inst.client.signUp(input),
    signOut: () => inst.client.signOut(),
  };
}

export function useUser(
  override?: VueSeaAuthInstance | SeaAuthClient,
  vueHooks?: VueRuntimeHooks
): VueUseUserResult {
  const inst = resolveInstance(override, vueHooks);
  return {
    user: inst.user,
    isAuthenticated: inst.isAuthenticated,
    isPending: inst.isPending,
    error: inst.error,
    updateAccount: (input: UpdateAccountInput) => inst.client.updateAccount(input),
    verifyEmail: (input: { readonly token: string }) => inst.client.verifyEmail(input),
    refresh: inst.refreshSession,
  };
}

export function useOrganization(
  override?: VueSeaAuthInstance | SeaAuthClient,
  vueHooks?: VueRuntimeHooks
): VueUseOrganizationResult {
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
    acceptInvitation: inst.acceptInvitation,
  };
}

export function usePermission(
  input: VuePermissionInput,
  override?: VueSeaAuthInstance | SeaAuthClient,
  vueHooks?: VueRuntimeHooks
): VueUsePermissionResult {
  const inst = resolveInstance(override, vueHooks);
  const enabled = input.enabled ?? true;

  const allowedRef = createReactiveRef(false);
  const isPendingRef = createReactiveRef(false);
  const errorRef = createReactiveRef<SeaAuthClientError | null>(null);
  const decisionRef = createReactiveRef<VuePermissionDecision | null>(null);

  async function recheck(): Promise<VuePermissionDecision | null> {
    if (!enabled || !inst.user.value) {
      allowedRef.set(false);
      isPendingRef.set(false);
      errorRef.set(null);
      decisionRef.set(null);
      return null;
    }

    const effectiveOrgId = input.organizationId ?? inst.activeOrganizationId.value ?? undefined;
    isPendingRef.set(true);
    errorRef.set(null);

    const res = await inst.client.rbac.check({
      permission: input.permission,
      ...(effectiveOrgId !== undefined ? { organizationId: effectiveOrgId } : {}),
      ...(input.teamId !== undefined ? { teamId: input.teamId } : {}),
      ...(input.resource !== undefined ? { resource: input.resource } : {}),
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

  let lastKey = '';
  const maybeRecheck = () => {
    const userId = inst.user.value?.id ?? '';
    const orgId = input.organizationId ?? inst.activeOrganizationId.value ?? '';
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
    stop,
  };
}
