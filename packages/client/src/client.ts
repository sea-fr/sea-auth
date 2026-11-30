import type { SeaAuthClientError } from './errors';
import { createFetchTransport } from './transport';
import type {
  AuthClientResult,
  ChangePasswordInput,
  ChangePasswordResponse,
  ClientFetchTransport,
  ClientSession,
  ClientUser,
  DeleteAccountInput,
  ForgotPasswordInput,
  HealthResponse,
  ListSessionsResponse,
  MagicLinkRequestInput,
  OtpSendEmailInput,
  OtpSendPhoneInput,
  OtpVerifyEmailInput,
  OtpVerifyPhoneInput,
  PluginExtensionMap,
  RbacAddMemberInput,
  RbacCheckInput,
  RbacCreateOrganizationInput,
  RefreshSessionResponse,
  RequestOptions,
  ResetPasswordInput,
  RevokeAllSessionsResponse,
  RevokeSessionResponse,
  SeaAuthClientOptions,
  SeaAuthClientPlugin,
  SessionListener,
  SessionResponse,
  SessionSnapshot,
  SignInInput,
  SignInResponse,
  SignOutResponse,
  SignUpInput,
  SignUpResponse,
  TwoFactorDisableInput,
  TwoFactorVerifyInput,
  UpdateAccountInput,
} from './types';

export interface ReactiveSessionStore {
  readonly getSnapshot: () => SessionSnapshot;
  readonly subscribe: (listener: SessionListener) => () => void;
  readonly refresh: (options?: RequestOptions) => Promise<AuthClientResult<SessionResponse>>;
}

export interface SeaAuthClient<
  TPlugins extends readonly SeaAuthClientPlugin[] = readonly [],
> {
  readonly $fetch: ClientFetchTransport['request'];
  readonly buildUrl: ClientFetchTransport['buildUrl'];
  readonly setBearerToken: ClientFetchTransport['setBearerToken'];
  readonly getBearerToken: ClientFetchTransport['getBearerToken'];

  /** Framework-agnostic reactive session store (compatible with React useSyncExternalStore, Svelte, Vue, Solid). */
  readonly session: ReactiveSessionStore;

  // --- Core Auth Lifecycle ---
  readonly health: (options?: RequestOptions) => Promise<AuthClientResult<HealthResponse>>;
  readonly signUp: (
    input: SignUpInput,
    options?: RequestOptions
  ) => Promise<AuthClientResult<SignUpResponse>>;
  readonly signIn: (
    input: SignInInput,
    options?: RequestOptions
  ) => Promise<AuthClientResult<SignInResponse>>;
  readonly signOut: (options?: RequestOptions) => Promise<AuthClientResult<SignOutResponse>>;
  readonly getSession: (options?: RequestOptions) => Promise<AuthClientResult<SessionResponse>>;
  readonly refreshSession: (
    input?: { readonly rotateToken?: boolean },
    options?: RequestOptions
  ) => Promise<AuthClientResult<RefreshSessionResponse>>;
  readonly listSessions: (
    options?: RequestOptions
  ) => Promise<AuthClientResult<ListSessionsResponse>>;
  readonly revokeSession: (
    sessionId: string,
    options?: RequestOptions
  ) => Promise<AuthClientResult<RevokeSessionResponse>>;
  readonly revokeAllSessions: (
    input?: { readonly exceptCurrent?: boolean },
    options?: RequestOptions
  ) => Promise<AuthClientResult<RevokeAllSessionsResponse>>;

  // --- Account & Credentials ---
  readonly updateAccount: (
    input: UpdateAccountInput,
    options?: RequestOptions
  ) => Promise<AuthClientResult<{ readonly user: ClientUser }>>;
  readonly deleteAccount: (
    input: DeleteAccountInput,
    options?: RequestOptions
  ) => Promise<AuthClientResult<{ readonly deleted: boolean }>>;
  readonly changePassword: (
    input: ChangePasswordInput,
    options?: RequestOptions
  ) => Promise<AuthClientResult<ChangePasswordResponse>>;
  readonly forgotPassword: (
    input: ForgotPasswordInput,
    options?: RequestOptions
  ) => Promise<AuthClientResult<{ readonly accepted: boolean }>>;
  readonly resetPassword: (
    input: ResetPasswordInput,
    options?: RequestOptions
  ) => Promise<AuthClientResult<{ readonly reset: boolean; readonly revokedSessions?: number }>>;
  readonly requestEmailVerification: (
    input?: { readonly email?: string; readonly redirectTo?: string },
    options?: RequestOptions
  ) => Promise<AuthClientResult<{ readonly accepted: boolean }>>;
  readonly verifyEmail: (
    input: { readonly token: string },
    options?: RequestOptions
  ) => Promise<AuthClientResult<{ readonly user: ClientUser }>>;

  // --- Official Plugin Clients ---
  readonly oauth: {
    readonly getAuthorizationUrl: (
      provider: string,
      params?: { readonly redirectTo?: string }
    ) => string;
  };
  readonly magicLink: {
    readonly request: (
      input: MagicLinkRequestInput,
      options?: RequestOptions
    ) => Promise<AuthClientResult<Record<string, unknown>>>;
    readonly verify: (
      input: { readonly token: string },
      options?: RequestOptions
    ) => Promise<AuthClientResult<SignInResponse>>;
  };
  readonly otp: {
    readonly sendEmail: (
      input: OtpSendEmailInput,
      options?: RequestOptions
    ) => Promise<AuthClientResult<Record<string, unknown>>>;
    readonly verifyEmail: (
      input: OtpVerifyEmailInput,
      options?: RequestOptions
    ) => Promise<AuthClientResult<Record<string, unknown>>>;
    readonly sendPhone: (
      input: OtpSendPhoneInput,
      options?: RequestOptions
    ) => Promise<AuthClientResult<Record<string, unknown>>>;
    readonly verifyPhone: (
      input: OtpVerifyPhoneInput,
      options?: RequestOptions
    ) => Promise<AuthClientResult<Record<string, unknown>>>;
  };
  readonly twoFactor: {
    readonly setup: (
      options?: RequestOptions
    ) => Promise<AuthClientResult<Record<string, unknown>>>;
    readonly verifySetup: (
      input: { readonly code: string },
      options?: RequestOptions
    ) => Promise<AuthClientResult<Record<string, unknown>>>;
    readonly verify: (
      input: TwoFactorVerifyInput,
      options?: RequestOptions
    ) => Promise<AuthClientResult<Record<string, unknown>>>;
    readonly disable: (
      input: TwoFactorDisableInput,
      options?: RequestOptions
    ) => Promise<AuthClientResult<Record<string, unknown>>>;
  };
  readonly passkey: {
    readonly getRegistrationOptions: (
      options?: RequestOptions
    ) => Promise<AuthClientResult<Record<string, unknown>>>;
    readonly verifyRegistration: (
      input: Readonly<Record<string, unknown>>,
      options?: RequestOptions
    ) => Promise<AuthClientResult<Record<string, unknown>>>;
    readonly getAuthenticationOptions: (
      input?: { readonly email?: string },
      options?: RequestOptions
    ) => Promise<AuthClientResult<Record<string, unknown>>>;
    readonly verifyAuthentication: (
      input: Readonly<Record<string, unknown>>,
      options?: RequestOptions
    ) => Promise<AuthClientResult<Record<string, unknown>>>;
    readonly list: (
      options?: RequestOptions
    ) => Promise<AuthClientResult<{ readonly passkeys: readonly Record<string, unknown>[] }>>;
  };
  readonly rbac: {
    readonly listOrganizations: (
      options?: RequestOptions
    ) => Promise<AuthClientResult<{ readonly organizations: readonly Record<string, unknown>[] }>>;
    readonly createOrganization: (
      input: RbacCreateOrganizationInput,
      options?: RequestOptions
    ) => Promise<AuthClientResult<Record<string, unknown>>>;
    readonly check: (
      input: RbacCheckInput,
      options?: RequestOptions
    ) => Promise<AuthClientResult<{ readonly decision: Record<string, unknown> }>>;
    readonly addMember: (
      input: RbacAddMemberInput,
      options?: RequestOptions
    ) => Promise<AuthClientResult<Record<string, unknown>>>;
    readonly acceptInvitation: (
      input: { readonly token: string },
      options?: RequestOptions
    ) => Promise<AuthClientResult<Record<string, unknown>>>;
  };

  /** Registered custom client plugins keyed by plugin id. */
  readonly ext: PluginExtensionMap<TPlugins>;
}

/**
 * Helper for creating strictly typed custom `@sea-auth/client` plugins.
 */
export function createClientPlugin<
  TId extends string,
  TExtension extends Readonly<Record<string, unknown>>,
>(
  plugin: SeaAuthClientPlugin<TId, TExtension>
): SeaAuthClientPlugin<TId, TExtension> {
  return plugin;
}

/**
 * Unwraps an `AuthClientResult<T>` into `T`, throwing `SeaAuthClientError` on failure.
 */
export function unwrapResult<T>(result: AuthClientResult<T>): T {
  if (result.error) {
    throw result.error;
  }
  return result.data;
}

/**
 * Creates a typed, cookie-first, SSR-safe Sea Auth Fetch client.
 */
export function createAuthClient<
  const TPlugins extends readonly SeaAuthClientPlugin[] = readonly [],
>(options: SeaAuthClientOptions<TPlugins> = {}): SeaAuthClient<TPlugins> {
  const transport = createFetchTransport(options);

  let snapshot: SessionSnapshot = {
    status: 'idle',
    user: null,
    session: null,
    error: null,
    updatedAt: null,
  };
  const listeners = new Set<SessionListener>();

  function emitSnapshot(next: SessionSnapshot): void {
    snapshot = Object.freeze(next);
    for (const listener of listeners) {
      try {
        listener(snapshot);
      } catch {
        // Isolate subscriber errors so one broken UI listener never breaks auth updates.
      }
    }
  }

  function updateSessionState(
    user: ClientUser | null,
    session: ClientSession | null,
    error: SeaAuthClientError | null = null
  ): void {
    emitSnapshot({
      status: user && session ? 'authenticated' : 'unauthenticated',
      user,
      session,
      error,
      updatedAt: Date.now(),
    });
  }

  async function getSession(
    reqOptions?: RequestOptions
  ): Promise<AuthClientResult<SessionResponse>> {
    if (snapshot.status === 'idle') {
      emitSnapshot({ ...snapshot, status: 'loading' });
    }
    const result = await transport.request<SessionResponse>('GET', '/session', undefined, reqOptions);
    if (result.error) {
      emitSnapshot({
        status: snapshot.user && snapshot.session ? 'authenticated' : 'unauthenticated',
        user: snapshot.user,
        session: snapshot.session,
        error: result.error,
        updatedAt: Date.now(),
      });
    } else {
      updateSessionState(result.data.user, result.data.session, null);
    }
    return result;
  }

  const extRecord: Record<string, unknown> = {};
  if (options.plugins) {
    for (const plugin of options.plugins) {
      extRecord[plugin.id] = plugin.create(transport);
    }
  }

  return {
    $fetch: transport.request,
    buildUrl: transport.buildUrl,
    setBearerToken: transport.setBearerToken,
    getBearerToken: transport.getBearerToken,

    session: {
      getSnapshot: () => snapshot,
      subscribe: (listener) => {
        listeners.add(listener);
        return () => {
          listeners.delete(listener);
        };
      },
      refresh: (reqOptions) => getSession(reqOptions),
    },

    health: (reqOptions) =>
      transport.request<HealthResponse>('GET', '/health', undefined, reqOptions),

    signUp: async (input, reqOptions) => {
      const result = await transport.request<SignUpResponse>('POST', '/sign-up', input, reqOptions);
      if (!result.error) {
        updateSessionState(result.data.user, result.data.session, null);
      }
      return result;
    },

    signIn: async (input, reqOptions) => {
      const result = await transport.request<SignInResponse>('POST', '/sign-in', input, reqOptions);
      if (!result.error) {
        updateSessionState(result.data.user, result.data.session, null);
      }
      return result;
    },

    signOut: async (reqOptions) => {
      const result = await transport.request<SignOutResponse>('POST', '/sign-out', {}, reqOptions);
      if (!result.error) {
        transport.setBearerToken(null);
        updateSessionState(null, null, null);
      }
      return result;
    },

    getSession,

    refreshSession: async (input, reqOptions) => {
      const result = await transport.request<RefreshSessionResponse>(
        'POST',
        '/session/refresh',
        input ?? {},
        reqOptions
      );
      if (!result.error) {
        updateSessionState(result.data.user, result.data.session, null);
      }
      return result;
    },

    listSessions: (reqOptions) =>
      transport.request<ListSessionsResponse>('GET', '/sessions', undefined, reqOptions),

    revokeSession: (sessionId, reqOptions) =>
      transport.request<RevokeSessionResponse>(
        'DELETE',
        `/sessions/${encodeURIComponent(sessionId)}`,
        undefined,
        reqOptions
      ),

    revokeAllSessions: (input, reqOptions) =>
      transport.request<RevokeAllSessionsResponse>(
        'POST',
        '/sessions/revoke-all',
        input ?? {},
        reqOptions
      ),

    updateAccount: async (input, reqOptions) => {
      const result = await transport.request<{ readonly user: ClientUser }>(
        'PATCH',
        '/account',
        input,
        reqOptions
      );
      if (!result.error && snapshot.session) {
        updateSessionState(result.data.user, snapshot.session, null);
      }
      return result;
    },

    deleteAccount: async (input, reqOptions) => {
      const result = await transport.request<{ readonly deleted: boolean }>(
        'POST',
        '/account/delete',
        input,
        reqOptions
      );
      if (!result.error && result.data.deleted) {
        transport.setBearerToken(null);
        updateSessionState(null, null, null);
      }
      return result;
    },

    changePassword: async (input, reqOptions) => {
      const result = await transport.request<ChangePasswordResponse>(
        'POST',
        '/password/change',
        input,
        reqOptions
      );
      if (!result.error && snapshot.user) {
        updateSessionState(snapshot.user, result.data.session, null);
      }
      return result;
    },

    forgotPassword: (input, reqOptions) =>
      transport.request<{ readonly accepted: boolean }>(
        'POST',
        '/password/forgot',
        input,
        reqOptions
      ),

    resetPassword: (input, reqOptions) =>
      transport.request<{ readonly reset: boolean; readonly revokedSessions?: number }>(
        'POST',
        '/password/reset',
        input,
        reqOptions
      ),

    requestEmailVerification: (input, reqOptions) =>
      transport.request<{ readonly accepted: boolean }>(
        'POST',
        '/email/verify/request',
        input ?? {},
        reqOptions
      ),

    verifyEmail: async (input, reqOptions) => {
      const result = await transport.request<{ readonly user: ClientUser }>(
        'POST',
        '/email/verify',
        input,
        reqOptions
      );
      if (!result.error && snapshot.session) {
        updateSessionState(result.data.user, snapshot.session, null);
      }
      return result;
    },

    oauth: {
      getAuthorizationUrl: (provider, params) =>
        transport.buildUrl(
          `/oauth/${encodeURIComponent(provider.trim().toLowerCase())}/authorize`,
          params?.redirectTo !== undefined ? { redirectTo: params.redirectTo } : undefined
        ),
    },

    magicLink: {
      request: (input, reqOptions) =>
        transport.request<Record<string, unknown>>('POST', '/magic-link/request', input, reqOptions),
      verify: async (input, reqOptions) => {
        const result = await transport.request<SignInResponse>(
          'POST',
          '/magic-link/verify',
          input,
          reqOptions
        );
        if (!result.error) {
          updateSessionState(result.data.user, result.data.session, null);
        }
        return result;
      },
    },

    otp: {
      sendEmail: (input, reqOptions) =>
        transport.request<Record<string, unknown>>('POST', '/otp/email/send', input, reqOptions),
      verifyEmail: (input, reqOptions) =>
        transport.request<Record<string, unknown>>('POST', '/otp/email/verify', input, reqOptions),
      sendPhone: (input, reqOptions) =>
        transport.request<Record<string, unknown>>('POST', '/otp/phone/send', input, reqOptions),
      verifyPhone: (input, reqOptions) =>
        transport.request<Record<string, unknown>>('POST', '/otp/phone/verify', input, reqOptions),
    },

    twoFactor: {
      setup: (reqOptions) =>
        transport.request<Record<string, unknown>>('POST', '/two-factor/setup', {}, reqOptions),
      verifySetup: (input, reqOptions) =>
        transport.request<Record<string, unknown>>(
          'POST',
          '/two-factor/verify-setup',
          input,
          reqOptions
        ),
      verify: (input, reqOptions) =>
        transport.request<Record<string, unknown>>('POST', '/two-factor/verify', input, reqOptions),
      disable: (input, reqOptions) =>
        transport.request<Record<string, unknown>>('POST', '/two-factor/disable', input, reqOptions),
    },

    passkey: {
      getRegistrationOptions: (reqOptions) =>
        transport.request<Record<string, unknown>>(
          'POST',
          '/passkey/register/options',
          {},
          reqOptions
        ),
      verifyRegistration: (input, reqOptions) =>
        transport.request<Record<string, unknown>>(
          'POST',
          '/passkey/register/verify',
          input,
          reqOptions
        ),
      getAuthenticationOptions: (input, reqOptions) =>
        transport.request<Record<string, unknown>>(
          'POST',
          '/passkey/authenticate/options',
          input ?? {},
          reqOptions
        ),
      verifyAuthentication: (input, reqOptions) =>
        transport.request<Record<string, unknown>>(
          'POST',
          '/passkey/authenticate/verify',
          input,
          reqOptions
        ),
      list: (reqOptions) =>
        transport.request<{ readonly passkeys: readonly Record<string, unknown>[] }>(
          'GET',
          '/passkey/list',
          undefined,
          reqOptions
        ),
    },

    rbac: {
      listOrganizations: (reqOptions) =>
        transport.request<{ readonly organizations: readonly Record<string, unknown>[] }>(
          'GET',
          '/rbac/organizations',
          undefined,
          reqOptions
        ),
      createOrganization: (input, reqOptions) =>
        transport.request<Record<string, unknown>>('POST', '/rbac/organizations', input, reqOptions),
      check: (input, reqOptions) =>
        transport.request<{ readonly decision: Record<string, unknown> }>(
          'POST',
          '/rbac/check',
          input,
          reqOptions
        ),
      addMember: (input, reqOptions) =>
        transport.request<Record<string, unknown>>(
          'POST',
          '/rbac/organizations/members',
          input,
          reqOptions
        ),
      acceptInvitation: (input, reqOptions) =>
        transport.request<Record<string, unknown>>(
          'POST',
          '/rbac/invitations/accept',
          input,
          reqOptions
        ),
    },

    ext: Object.freeze(extRecord) as PluginExtensionMap<TPlugins>,
  };
}
