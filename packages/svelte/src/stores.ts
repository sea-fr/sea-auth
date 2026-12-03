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
  SvelteAuthBundle,
  SvelteAuthOptions,
  SvelteOrganizationRecord,
  SvelteOrganizationState,
  SvelteOrganizationStore,
  SveltePermissionDecision,
  SveltePermissionInput,
  SveltePermissionState,
  SveltePermissionStore,
  SvelteSessionState,
  SvelteSessionStore,
  SvelteSubscriber,
  SvelteUserState,
  SvelteUserStore,
} from './types';

function toSessionState(
  snapshot: SessionSnapshot,
  fallback?: { readonly user?: SvelteSessionState['user']; readonly session?: SvelteSessionState['session'] }
): SvelteSessionState {
  if (
    snapshot.status === 'idle' &&
    fallback &&
    (fallback.user !== undefined || fallback.session !== undefined)
  ) {
    const isAuthenticated = Boolean(fallback.user && fallback.session);
    return Object.freeze({
      status: isAuthenticated ? 'authenticated' : 'unauthenticated',
      user: fallback.user ?? null,
      session: fallback.session ?? null,
      error: null,
      isPending: false,
      isAuthenticated,
      updatedAt: null,
    });
  }

  return Object.freeze({
    status: snapshot.status,
    user: snapshot.user,
    session: snapshot.session,
    error: snapshot.error,
    isPending: snapshot.status === 'idle' || snapshot.status === 'loading',
    isAuthenticated: snapshot.status === 'authenticated' && snapshot.user !== null,
    updatedAt: snapshot.updatedAt,
  });
}

function normalizeOrganization(raw: Record<string, unknown>): SvelteOrganizationRecord {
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

function normalizeDecision(raw: Record<string, unknown>): SveltePermissionDecision {
  return {
    allowed: raw.allowed === true,
    reason: typeof raw.reason === 'string' ? raw.reason : raw.allowed === true ? 'Allowed' : 'Denied',
    ...(typeof raw.matchedRole === 'string' ? { matchedRole: raw.matchedRole } : {}),
    ...(typeof raw.matchedPolicy === 'string' ? { matchedPolicy: raw.matchedPolicy } : {}),
  };
}

/**
 * Creates a Svelte Readable store (`$session`) bound to `client.session`.
 */
export function createSessionStore(
  client: SeaAuthClient,
  options: Pick<SvelteAuthOptions, 'initialUser' | 'initialSession' | 'autoFetch'> = {}
): SvelteSessionStore {
  const fallback =
    options.initialUser !== undefined || options.initialSession !== undefined
      ? { user: options.initialUser ?? null, session: options.initialSession ?? null }
      : undefined;

  let currentState = toSessionState(client.session.getSnapshot(), fallback);
  const subscribers = new Set<SvelteSubscriber<SvelteSessionState>>();

  const emit = (next: SvelteSessionState) => {
    currentState = next;
    for (const sub of subscribers) {
      sub(currentState);
    }
  };

  const unsubscribeClient = client.session.subscribe((snapshot) => {
    emit(toSessionState(snapshot, fallback));
  });

  if (options.autoFetch && client.session.getSnapshot().status === 'idle') {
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
    signIn: (input: SignInInput) => client.signIn(input),
    signUp: (input: SignUpInput) => client.signUp(input),
    signOut: () => client.signOut(),
    destroy() {
      unsubscribeClient();
      subscribers.clear();
    },
  };
}

/**
 * Creates a derived Svelte Readable user store (`$user`).
 */
export function createUserStore(
  sessionStore: SvelteSessionStore,
  client: SeaAuthClient
): SvelteUserStore {
  const toUserState = (s: SvelteSessionState): SvelteUserState =>
    Object.freeze({
      user: s.user,
      isAuthenticated: s.isAuthenticated,
      isPending: s.isPending,
      error: s.error,
    });

  let currentState = toUserState(sessionStore.current);
  const subscribers = new Set<SvelteSubscriber<SvelteUserState>>();

  const unsubSession = sessionStore.subscribe((next) => {
    const mapped = toUserState(next);
    if (
      mapped.user === currentState.user &&
      mapped.isAuthenticated === currentState.isAuthenticated &&
      mapped.isPending === currentState.isPending &&
      mapped.error === currentState.error
    ) {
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
    updateAccount: (input: UpdateAccountInput) => client.updateAccount(input),
    verifyEmail: (input: { readonly token: string }) => client.verifyEmail(input),
    refresh: () => sessionStore.refresh(),
    destroy() {
      unsubSession();
      subscribers.clear();
    },
  };
}

/**
 * Creates a multi-tenant Svelte Readable organization store (`$organization`).
 */
export function createOrganizationStore(
  client: SeaAuthClient,
  sessionStore: SvelteSessionStore,
  options: Pick<
    SvelteAuthOptions,
    'initialOrganizations' | 'initialActiveOrganizationId' | 'autoFetchOrganizations'
  > = {}
): SvelteOrganizationStore {
  const initialOrgs = options.initialOrganizations ?? [];
  const initialActiveId =
    options.initialActiveOrganizationId !== undefined
      ? options.initialActiveOrganizationId
      : initialOrgs[0]?.id ?? null;

  let currentState: SvelteOrganizationState = Object.freeze({
    organizations: initialOrgs,
    activeOrganizationId: initialActiveId,
    activeOrganization:
      initialActiveId !== null ? initialOrgs.find((o) => o.id === initialActiveId) ?? null : null,
    isPending: false,
    error: null,
  });

  const subscribers = new Set<SvelteSubscriber<SvelteOrganizationState>>();

  const emit = (patch: Partial<SvelteOrganizationState>) => {
    const orgs = patch.organizations ?? currentState.organizations;
    const activeId =
      patch.activeOrganizationId !== undefined
        ? patch.activeOrganizationId
        : currentState.activeOrganizationId;
    const activeOrg =
      activeId !== null ? orgs.find((o) => o.id === activeId) ?? null : null;

    currentState = Object.freeze({
      organizations: orgs,
      activeOrganizationId: activeId,
      activeOrganization: activeOrg,
      isPending: patch.isPending ?? currentState.isPending,
      error: patch.error !== undefined ? patch.error : currentState.error,
    });
    for (const sub of subscribers) {
      sub(currentState);
    }
  };

  async function refresh(): Promise<readonly SvelteOrganizationRecord[]> {
    emit({ isPending: true, error: null });
    const res = await client.rbac.listOrganizations();
    if (res.error) {
      emit({ isPending: false, error: res.error });
      return currentState.organizations;
    }
    const normalized = res.data.organizations.map(normalizeOrganization);
    const nextActive =
      currentState.activeOrganizationId &&
      normalized.some((o) => o.id === currentState.activeOrganizationId)
        ? currentState.activeOrganizationId
        : normalized[0]?.id ?? null;
    emit({
      organizations: normalized,
      activeOrganizationId: nextActive,
      isPending: false,
      error: null,
    });
    return normalized;
  }

  let lastUserId: string | null = sessionStore.current.user?.id ?? null;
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
    setActiveOrganization(organizationId: string | null) {
      emit({ activeOrganizationId: organizationId });
    },
    async createOrganization(
      input: RbacCreateOrganizationInput
    ): Promise<AuthClientResult<Record<string, unknown>>> {
      emit({ isPending: true, error: null });
      const res = await client.rbac.createOrganization(input);
      if (res.error) {
        emit({ isPending: false, error: res.error });
        return res;
      }
      const rawOrg =
        res.data.organization && typeof res.data.organization === 'object'
          ? (res.data.organization as Record<string, unknown>)
          : res.data;
      const created = normalizeOrganization(rawOrg);
      if (created.id) {
        const merged = [...currentState.organizations.filter((o) => o.id !== created.id), created];
        emit({
          organizations: merged,
          activeOrganizationId: created.id,
          isPending: false,
          error: null,
        });
      } else {
        await refresh();
      }
      return res;
    },
    async addMember(input: RbacAddMemberInput) {
      emit({ isPending: true, error: null });
      const res = await client.rbac.addMember(input);
      emit({ isPending: false, error: res.error ?? null });
      return res;
    },
    async acceptInvitation(input: { readonly token: string }) {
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
    },
  };
}

/**
 * Creates a reactive RBAC permission store (`$permission`) that re-evaluates on user or workspace changes.
 */
export function createPermissionStore(
  client: SeaAuthClient,
  sessionStore: SvelteSessionStore,
  organizationStore: SvelteOrganizationStore,
  input: SveltePermissionInput
): SveltePermissionStore {
  const enabled = input.enabled ?? true;
  let currentState: SveltePermissionState = Object.freeze({
    allowed: false,
    isPending: false,
    error: null,
    decision: null,
  });
  const subscribers = new Set<SvelteSubscriber<SveltePermissionState>>();

  const emit = (next: SveltePermissionState) => {
    currentState = Object.freeze(next);
    for (const sub of subscribers) {
      sub(currentState);
    }
  };

  async function recheck(): Promise<SveltePermissionDecision | null> {
    const user = sessionStore.current.user;
    if (!enabled || !user) {
      emit({ allowed: false, isPending: false, error: null, decision: null });
      return null;
    }

    const effectiveOrgId = input.organizationId ?? organizationStore.current.activeOrganizationId ?? undefined;
    emit({ ...currentState, isPending: true, error: null });

    const res = await client.rbac.check({
      permission: input.permission,
      ...(effectiveOrgId !== undefined ? { organizationId: effectiveOrgId } : {}),
      ...(input.teamId !== undefined ? { teamId: input.teamId } : {}),
      ...(input.resource !== undefined ? { resource: input.resource } : {}),
    });

    if (res.error) {
      emit({
        allowed: false,
        isPending: false,
        error: res.error as SeaAuthClientError,
        decision: { allowed: false, reason: res.error.message },
      });
      return null;
    }

    const decision = normalizeDecision(res.data.decision);
    emit({
      allowed: decision.allowed,
      isPending: false,
      error: null,
      decision,
    });
    return decision;
  }

  let lastKey = '';
  const maybeRecheck = () => {
    const userId = sessionStore.current.user?.id ?? '';
    const orgId = input.organizationId ?? organizationStore.current.activeOrganizationId ?? '';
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
    },
  };
}

/**
 * Creates a complete reactive Svelte/Seakit auth store bundle (`session`, `user`, `organization`, `createPermission`).
 */
export function createSvelteAuth(
  client: SeaAuthClient,
  options: SvelteAuthOptions = {}
): SvelteAuthBundle {
  const session = createSessionStore(client, options);
  const user = createUserStore(session, client);
  const organization = createOrganizationStore(client, session, options);
  const trackedPermissions = new Set<SveltePermissionStore>();

  return {
    client,
    session,
    user,
    organization,
    createPermission(input: SveltePermissionInput) {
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
    },
  };
}
