import { useCallback, useEffect, useState, useSyncExternalStore } from 'react';
import type {
  AuthClientResult,
  SeaAuthClientError,
  SessionSnapshot,
  SignInInput,
  SignUpInput,
  UpdateAccountInput,
} from '@sea-auth/client';
import { useSeaAuthContext } from './context';
import type {
  PermissionDecision,
  UseOrganizationResult,
  UsePermissionInput,
  UsePermissionResult,
  UseSeaAuthResult,
  UseSessionResult,
  UseUserResult,
} from './types';

function useSessionSnapshot(): SessionSnapshot {
  const { client, getClientSnapshot, getServerSnapshot } = useSeaAuthContext();
  return useSyncExternalStore(
    client.session.subscribe,
    getClientSnapshot,
    getServerSnapshot
  );
}

/**
 * Returns the full Sea Auth client, reactive session state, and active multi-tenant workspace helpers.
 */
export function useSeaAuth(): UseSeaAuthResult {
  const ctx = useSeaAuthContext();
  const session = useSessionSnapshot();

  const refreshSession = useCallback(() => ctx.client.getSession(), [ctx.client]);

  return {
    client: ctx.client,
    session,
    user: session.user,
    isAuthenticated: session.status === 'authenticated' && session.user !== null,
    isPending: session.status === 'idle' || session.status === 'loading',
    activeOrganization: ctx.organizationState.activeOrganization,
    organizations: ctx.organizationState.organizations,
    setActiveOrganization: ctx.setActiveOrganization,
    refreshOrganizations: ctx.refreshOrganizations,
    refreshSession,
  };
}

/**
 * Reactive session hook wired directly to `@sea-auth/client`'s `ReactiveSessionStore`.
 */
export function useSession(): UseSessionResult {
  const { client } = useSeaAuthContext();
  const snapshot = useSessionSnapshot();

  const refresh = useCallback(() => client.getSession(), [client]);
  const signIn = useCallback((input: SignInInput) => client.signIn(input), [client]);
  const signUp = useCallback((input: SignUpInput) => client.signUp(input), [client]);
  const signOut = useCallback(() => client.signOut(), [client]);

  return {
    status: snapshot.status,
    data: snapshot,
    session: snapshot.session,
    user: snapshot.user,
    error: snapshot.error,
    isPending: snapshot.status === 'idle' || snapshot.status === 'loading',
    isAuthenticated: snapshot.status === 'authenticated' && snapshot.user !== null,
    refresh,
    signIn,
    signUp,
    signOut,
  };
}

/**
 * Focused hook for reading and mutating the authenticated user profile.
 */
export function useUser(): UseUserResult {
  const { client } = useSeaAuthContext();
  const snapshot = useSessionSnapshot();

  const updateAccount = useCallback(
    (input: UpdateAccountInput) => client.updateAccount(input),
    [client]
  );
  const verifyEmail = useCallback(
    (input: { readonly token: string }) => client.verifyEmail(input),
    [client]
  );
  const refresh = useCallback(() => client.getSession(), [client]);

  return {
    user: snapshot.user,
    isAuthenticated: snapshot.status === 'authenticated' && snapshot.user !== null,
    isPending: snapshot.status === 'idle' || snapshot.status === 'loading',
    error: snapshot.error,
    updateAccount,
    verifyEmail,
    refresh,
  };
}

/**
 * Multi-tenant workspace hook for listing, switching, and creating `@sea-auth/rbac` organizations.
 */
export function useOrganization(): UseOrganizationResult {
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
    acceptInvitation: ctx.acceptInvitation,
  };
}

function normalizeDecision(raw: Record<string, unknown>): PermissionDecision {
  return {
    allowed: raw.allowed === true,
    reason: typeof raw.reason === 'string' ? raw.reason : raw.allowed === true ? 'Allowed' : 'Denied',
    ...(typeof raw.matchedRole === 'string' ? { matchedRole: raw.matchedRole } : {}),
    ...(typeof raw.matchedPolicy === 'string' ? { matchedPolicy: raw.matchedPolicy } : {}),
  };
}

/**
 * Fail-closed RBAC/ABAC permission check hook reactive to the active user and organization.
 */
export function usePermission(input: UsePermissionInput): UsePermissionResult {
  const ctx = useSeaAuthContext();
  const snapshot = useSessionSnapshot();
  const effectiveOrgId = input.organizationId ?? ctx.organizationState.activeOrganizationId ?? undefined;
  const enabled = input.enabled ?? true;

  const [decision, setDecision] = useState<PermissionDecision | null>(null);
  const [isPending, setIsPending] = useState<boolean>(false);
  const [error, setError] = useState<SeaAuthClientError | null>(null);

  const recheck = useCallback(async (): Promise<PermissionDecision | null> => {
    if (!enabled || !snapshot.user) {
      setDecision(null);
      setIsPending(false);
      return null;
    }

    setIsPending(true);
    setError(null);
    const res: AuthClientResult<{ readonly decision: Record<string, unknown> }> =
      await ctx.client.rbac.check({
        permission: input.permission,
        ...(effectiveOrgId !== undefined ? { organizationId: effectiveOrgId } : {}),
        ...(input.teamId !== undefined ? { teamId: input.teamId } : {}),
        ...(input.resource !== undefined ? { resource: input.resource } : {}),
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
    snapshot.user,
  ]);

  useEffect(() => {
    void recheck();
  }, [recheck]);

  return {
    allowed: decision?.allowed === true,
    isPending,
    error,
    decision,
    recheck,
  };
}
