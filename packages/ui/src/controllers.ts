import type {
  SeaAuthClient,
  SignInResponse,
  SignUpResponse,
} from '@sea-auth/client';
import { normalizeOrganizationRecord, type SeaAuthOrganization } from '@sea-auth/react';
import type {
  AuthControllerStatus,
  OtpChannel,
  PasskeyCredentialPayload,
  PasswordStrengthSummary,
  WebAuthnPasskeyRunner,
} from './types';

export interface HeadlessController<TState> {
  readonly getState: () => TState;
  readonly subscribe: (listener: (state: TState) => void) => () => void;
}

function createControllerStore<TState>(initial: TState) {
  let state: TState = Object.freeze(initial);
  const listeners = new Set<(next: TState) => void>();

  return {
    getState: () => state,
    subscribe: (listener: (next: TState) => void) => {
      listeners.add(listener);
      listener(state);
      return () => {
        listeners.delete(listener);
      };
    },
    setState: (patch: Partial<TState>) => {
      state = Object.freeze({ ...state, ...patch });
      for (const listener of listeners) {
        listener(state);
      }
    },
  };
}

/**
 * Evaluates password complexity locally for immediate UI strength feedback.
 */
export function evaluatePasswordStrength(password: string, minLength = 12): PasswordStrengthSummary {
  const meetsMinimum = password.length >= minLength;
  let scoreNum = 0;
  if (password.length >= minLength) scoreNum += 1;
  if (/[a-z]/.test(password) && /[A-Z]/.test(password)) scoreNum += 1;
  if (/\d/.test(password)) scoreNum += 1;
  if (/[^a-zA-Z0-9]/.test(password)) scoreNum += 1;

  const score = Math.min(4, scoreNum) as 0 | 1 | 2 | 3 | 4;
  const label =
    score <= 1 ? 'Weak' : score === 2 ? 'Fair' : score === 3 ? 'Good' : 'Strong';
  return { score, label, meetsMinimum };
}

export interface SignInControllerState {
  readonly email: string;
  readonly password: string;
  readonly status: AuthControllerStatus;
  readonly error: string | null;
  readonly result: SignInResponse | null;
}

export function createSignInController(
  client: SeaAuthClient,
  options: {
    readonly onSuccess?: (result: SignInResponse) => void;
    readonly onError?: (message: string) => void;
  } = {}
) {
  const store = createControllerStore<SignInControllerState>({
    email: '',
    password: '',
    status: 'idle',
    error: null,
    result: null,
  });

  return {
    getState: store.getState,
    subscribe: store.subscribe,
    setEmail(email: string) {
      store.setState({ email, error: null });
    },
    setPassword(password: string) {
      store.setState({ password, error: null });
    },
    getOAuthUrl(provider: string, redirectTo?: string) {
      return client.oauth.getAuthorizationUrl(
        provider,
        redirectTo !== undefined ? { redirectTo } : undefined
      );
    },
    async submit(): Promise<SignInResponse | null> {
      const { email, password } = store.getState();
      if (!email.trim() || !email.includes('@')) {
        const message = 'Please enter a valid email address.';
        store.setState({ status: 'error', error: message });
        options.onError?.(message);
        return null;
      }
      if (!password) {
        const message = 'Please enter your password.';
        store.setState({ status: 'error', error: message });
        options.onError?.(message);
        return null;
      }

      store.setState({ status: 'submitting', error: null });
      const res = await client.signIn({ email: email.trim(), password });
      if (res.error) {
        store.setState({ status: 'error', error: res.error.message });
        options.onError?.(res.error.message);
        return null;
      }

      store.setState({ status: 'success', error: null, result: res.data });
      options.onSuccess?.(res.data);
      return res.data;
    },
  };
}

export interface SignUpControllerState {
  readonly name: string;
  readonly email: string;
  readonly password: string;
  readonly strength: PasswordStrengthSummary;
  readonly status: AuthControllerStatus;
  readonly error: string | null;
  readonly requiresEmailVerification: boolean;
  readonly result: SignUpResponse | null;
}

export function createSignUpController(
  client: SeaAuthClient,
  options: {
    readonly minPasswordLength?: number;
    readonly requireName?: boolean;
    readonly redirectTo?: string;
    readonly onSuccess?: (result: SignUpResponse) => void;
    readonly onError?: (message: string) => void;
  } = {}
) {
  const minLength = options.minPasswordLength ?? 12;
  const store = createControllerStore<SignUpControllerState>({
    name: '',
    email: '',
    password: '',
    strength: evaluatePasswordStrength('', minLength),
    status: 'idle',
    error: null,
    requiresEmailVerification: false,
    result: null,
  });

  return {
    getState: store.getState,
    subscribe: store.subscribe,
    setName(name: string) {
      store.setState({ name, error: null });
    },
    setEmail(email: string) {
      store.setState({ email, error: null });
    },
    setPassword(password: string) {
      store.setState({
        password,
        strength: evaluatePasswordStrength(password, minLength),
        error: null,
      });
    },
    async submit(): Promise<SignUpResponse | null> {
      const { name, email, password, strength } = store.getState();
      if (options.requireName && !name.trim()) {
        const message = 'Please enter your full name.';
        store.setState({ status: 'error', error: message });
        options.onError?.(message);
        return null;
      }
      if (!email.trim() || !email.includes('@')) {
        const message = 'Please enter a valid email address.';
        store.setState({ status: 'error', error: message });
        options.onError?.(message);
        return null;
      }
      if (!strength.meetsMinimum) {
        const message = `Password must be at least ${minLength} characters.`;
        store.setState({ status: 'error', error: message });
        options.onError?.(message);
        return null;
      }

      store.setState({ status: 'submitting', error: null });
      const res = await client.signUp({
        email: email.trim(),
        password,
        ...(name.trim() ? { name: name.trim() } : {}),
        ...(options.redirectTo !== undefined ? { redirectTo: options.redirectTo } : {}),
      });

      if (res.error) {
        store.setState({ status: 'error', error: res.error.message });
        options.onError?.(res.error.message);
        return null;
      }

      store.setState({
        status: 'success',
        error: null,
        requiresEmailVerification: res.data.requiresEmailVerification,
        result: res.data,
      });
      options.onSuccess?.(res.data);
      return res.data;
    },
  };
}

export interface MagicLinkControllerState {
  readonly email: string;
  readonly token: string;
  readonly linkSent: boolean;
  readonly verified: boolean;
  readonly status: AuthControllerStatus;
  readonly error: string | null;
}

export function createMagicLinkController(
  client: SeaAuthClient,
  options: {
    readonly initialToken?: string;
    readonly redirectTo?: string;
    readonly onLinkSent?: (email: string) => void;
    readonly onVerified?: (result: SignInResponse) => void;
    readonly onError?: (message: string) => void;
  } = {}
) {
  const store = createControllerStore<MagicLinkControllerState>({
    email: '',
    token: options.initialToken ?? '',
    linkSent: false,
    verified: false,
    status: 'idle',
    error: null,
  });

  return {
    getState: store.getState,
    subscribe: store.subscribe,
    setEmail(email: string) {
      store.setState({ email, error: null });
    },
    setToken(token: string) {
      store.setState({ token, error: null });
    },
    async requestLink(): Promise<boolean> {
      const { email } = store.getState();
      if (!email.trim() || !email.includes('@')) {
        const message = 'Please enter a valid email address.';
        store.setState({ status: 'error', error: message });
        options.onError?.(message);
        return false;
      }
      store.setState({ status: 'submitting', error: null });
      const res = await client.magicLink.request({
        email: email.trim(),
        ...(options.redirectTo !== undefined ? { redirectTo: options.redirectTo } : {}),
      });
      if (res.error) {
        store.setState({ status: 'error', error: res.error.message });
        options.onError?.(res.error.message);
        return false;
      }
      store.setState({ status: 'success', linkSent: true, error: null });
      options.onLinkSent?.(email.trim());
      return true;
    },
    async verifyToken(explicitToken?: string): Promise<SignInResponse | null> {
      const token = (explicitToken ?? store.getState().token).trim();
      if (!token) {
        const message = 'Verification token is required.';
        store.setState({ status: 'error', error: message });
        options.onError?.(message);
        return null;
      }
      store.setState({ status: 'submitting', error: null });
      const res = await client.magicLink.verify({ token });
      if (res.error) {
        store.setState({ status: 'error', error: res.error.message });
        options.onError?.(res.error.message);
        return null;
      }
      store.setState({ status: 'success', verified: true, error: null });
      options.onVerified?.(res.data);
      return res.data;
    },
  };
}

export interface OtpControllerState {
  readonly channel: OtpChannel;
  readonly target: string;
  readonly code: string;
  readonly step: 'request' | 'verify' | 'verified';
  readonly status: AuthControllerStatus;
  readonly error: string | null;
}

export function createOtpController(
  client: SeaAuthClient,
  options: {
    readonly channel?: OtpChannel;
    readonly purpose?: string;
    readonly digits?: number;
    readonly onVerified?: (payload: Record<string, unknown>) => void;
    readonly onError?: (message: string) => void;
  } = {}
) {
  const digits = options.digits ?? 6;
  const store = createControllerStore<OtpControllerState>({
    channel: options.channel ?? 'email',
    target: '',
    code: '',
    step: 'request',
    status: 'idle',
    error: null,
  });

  return {
    getState: store.getState,
    subscribe: store.subscribe,
    setChannel(channel: OtpChannel) {
      store.setState({ channel, step: 'request', code: '', error: null });
    },
    setTarget(target: string) {
      store.setState({ target, error: null });
    },
    setCode(code: string) {
      store.setState({ code: code.replace(/\s+/g, ''), error: null });
    },
    resetToRequest() {
      store.setState({ step: 'request', code: '', status: 'idle', error: null });
    },
    async sendCode(): Promise<boolean> {
      const { channel, target } = store.getState();
      const trimmed = target.trim();
      if (channel === 'email' && (!trimmed || !trimmed.includes('@'))) {
        const message = 'Please enter a valid email address.';
        store.setState({ status: 'error', error: message });
        options.onError?.(message);
        return false;
      }
      if (channel === 'phone' && !/^\+[1-9]\d{6,14}$/.test(trimmed)) {
        const message = 'Please enter a valid E.164 phone number (e.g. +14155552671).';
        store.setState({ status: 'error', error: message });
        options.onError?.(message);
        return false;
      }

      store.setState({ status: 'submitting', error: null });
      const res =
        channel === 'email'
          ? await client.otp.sendEmail({
              email: trimmed,
              ...(options.purpose !== undefined ? { purpose: options.purpose } : {}),
            })
          : await client.otp.sendPhone({
              phone: trimmed,
              ...(options.purpose !== undefined ? { purpose: options.purpose } : {}),
            });

      if (res.error) {
        store.setState({ status: 'error', error: res.error.message });
        options.onError?.(res.error.message);
        return false;
      }
      store.setState({ status: 'idle', step: 'verify', error: null });
      return true;
    },
    async verifyCode(): Promise<Record<string, unknown> | null> {
      const { channel, target, code } = store.getState();
      if (code.length < digits) {
        const message = `Please enter the ${digits}-digit verification code.`;
        store.setState({ status: 'error', error: message });
        options.onError?.(message);
        return null;
      }

      store.setState({ status: 'submitting', error: null });
      const res =
        channel === 'email'
          ? await client.otp.verifyEmail({
              email: target.trim(),
              code,
              ...(options.purpose !== undefined ? { purpose: options.purpose } : {}),
            })
          : await client.otp.verifyPhone({
              phone: target.trim(),
              code,
              ...(options.purpose !== undefined ? { purpose: options.purpose } : {}),
            });

      if (res.error) {
        store.setState({ status: 'error', error: res.error.message });
        options.onError?.(res.error.message);
        return null;
      }

      store.setState({ status: 'success', step: 'verified', error: null });
      options.onVerified?.(res.data);
      return res.data;
    },
  };
}

export interface TwoFactorControllerState {
  readonly mode: 'totp' | 'backup';
  readonly code: string;
  readonly status: AuthControllerStatus;
  readonly error: string | null;
}

export function createTwoFactorController(
  client: SeaAuthClient,
  options: {
    readonly challengeToken: string;
    readonly onVerified?: (payload: Record<string, unknown>) => void;
    readonly onError?: (message: string) => void;
  }
) {
  const store = createControllerStore<TwoFactorControllerState>({
    mode: 'totp',
    code: '',
    status: 'idle',
    error: null,
  });

  return {
    getState: store.getState,
    subscribe: store.subscribe,
    setMode(mode: 'totp' | 'backup') {
      store.setState({ mode, code: '', status: 'idle', error: null });
    },
    setCode(code: string) {
      store.setState({ code: code.trim(), error: null });
    },
    async submit(): Promise<Record<string, unknown> | null> {
      const { mode, code } = store.getState();
      if (!options.challengeToken) {
        const message = 'Missing two-factor challenge token.';
        store.setState({ status: 'error', error: message });
        options.onError?.(message);
        return null;
      }
      if (mode === 'totp' && !/^\d{6}$/.test(code)) {
        const message = 'Enter the 6-digit code from your authenticator app.';
        store.setState({ status: 'error', error: message });
        options.onError?.(message);
        return null;
      }
      if (mode === 'backup' && code.length < 6) {
        const message = 'Enter one of your backup recovery codes.';
        store.setState({ status: 'error', error: message });
        options.onError?.(message);
        return null;
      }

      store.setState({ status: 'submitting', error: null });
      const res = await client.twoFactor.verify({
        challengeToken: options.challengeToken,
        code,
      });

      if (res.error) {
        store.setState({ status: 'error', error: res.error.message });
        options.onError?.(res.error.message);
        return null;
      }

      store.setState({ status: 'success', error: null });
      options.onVerified?.(res.data);
      return res.data;
    },
  };
}

export interface PasskeyControllerState {
  readonly status: AuthControllerStatus;
  readonly error: string | null;
  readonly passkeys: readonly Record<string, unknown>[];
}

export function createPasskeyController(
  client: SeaAuthClient,
  options: {
    readonly webAuthnRunner?: WebAuthnPasskeyRunner;
    readonly onSuccess?: (payload: Record<string, unknown>) => void;
    readonly onError?: (message: string) => void;
  } = {}
) {
  const store = createControllerStore<PasskeyControllerState>({
    status: 'idle',
    error: null,
    passkeys: [],
  });

  return {
    getState: store.getState,
    subscribe: store.subscribe,
    async loadPasskeys() {
      const res = await client.passkey.list();
      if (!res.error) {
        store.setState({ passkeys: res.data.passkeys });
      }
      return res;
    },
    async authenticate(email?: string): Promise<Record<string, unknown> | null> {
      store.setState({ status: 'submitting', error: null });
      const optRes = await client.passkey.getAuthenticationOptions(
        email !== undefined && email.trim() ? { email: email.trim() } : undefined
      );
      if (optRes.error) {
        store.setState({ status: 'error', error: optRes.error.message });
        options.onError?.(optRes.error.message);
        return null;
      }

      const runner = options.webAuthnRunner?.authenticate;
      if (!runner) {
        const message =
          'Browser WebAuthn runner not configured or navigator.credentials is unavailable.';
        store.setState({ status: 'error', error: message });
        options.onError?.(message);
        return null;
      }

      let assertion: PasskeyCredentialPayload;
      try {
        assertion = await runner(optRes.data);
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Passkey authentication cancelled.';
        store.setState({ status: 'error', error: message });
        options.onError?.(message);
        return null;
      }

      const verifyRes = await client.passkey.verifyAuthentication({
        ...assertion,
        challengeId: assertion.challengeId ?? optRes.data.challengeId,
      });
      if (verifyRes.error) {
        store.setState({ status: 'error', error: verifyRes.error.message });
        options.onError?.(verifyRes.error.message);
        return null;
      }

      store.setState({ status: 'success', error: null });
      await client.getSession();
      options.onSuccess?.(verifyRes.data);
      return verifyRes.data;
    },
    async enroll(deviceName?: string): Promise<Record<string, unknown> | null> {
      store.setState({ status: 'submitting', error: null });
      const optRes = await client.passkey.getRegistrationOptions();
      if (optRes.error) {
        store.setState({ status: 'error', error: optRes.error.message });
        options.onError?.(optRes.error.message);
        return null;
      }

      const runner = options.webAuthnRunner?.register;
      if (!runner) {
        const message =
          'Browser WebAuthn runner not configured or navigator.credentials is unavailable.';
        store.setState({ status: 'error', error: message });
        options.onError?.(message);
        return null;
      }

      let credential: PasskeyCredentialPayload;
      try {
        credential = await runner(optRes.data);
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Passkey registration cancelled.';
        store.setState({ status: 'error', error: message });
        options.onError?.(message);
        return null;
      }

      const verifyRes = await client.passkey.verifyRegistration({
        ...credential,
        challengeId: credential.challengeId ?? optRes.data.challengeId,
        ...(deviceName ? { deviceName } : {}),
      });
      if (verifyRes.error) {
        store.setState({ status: 'error', error: verifyRes.error.message });
        options.onError?.(verifyRes.error.message);
        return null;
      }

      store.setState({ status: 'success', error: null });
      const listRes = await client.passkey.list();
      if (!listRes.error) {
        store.setState({ passkeys: listRes.data.passkeys });
      }
      options.onSuccess?.(verifyRes.data);
      return verifyRes.data;
    },
  };
}

export interface OrganizationSwitcherControllerState {
  readonly organizations: readonly SeaAuthOrganization[];
  readonly activeOrganizationId: string | null;
  readonly activeOrganization: SeaAuthOrganization | null;
  readonly newOrgName: string;
  readonly status: AuthControllerStatus;
  readonly error: string | null;
}

export function createOrganizationSwitcherController(
  client: SeaAuthClient,
  options: {
    readonly initialOrganizations?: readonly SeaAuthOrganization[];
    readonly initialActiveOrganizationId?: string | null;
    readonly onSwitch?: (organization: SeaAuthOrganization | null) => void;
    readonly onCreate?: (organization: SeaAuthOrganization) => void;
    readonly onError?: (message: string) => void;
  } = {}
) {
  const initialOrgs = options.initialOrganizations ?? [];
  const initialActiveId =
    options.initialActiveOrganizationId !== undefined
      ? options.initialActiveOrganizationId
      : initialOrgs[0]?.id ?? null;

  const store = createControllerStore<OrganizationSwitcherControllerState>({
    organizations: initialOrgs,
    activeOrganizationId: initialActiveId,
    activeOrganization:
      initialActiveId !== null ? initialOrgs.find((o) => o.id === initialActiveId) ?? null : null,
    newOrgName: '',
    status: 'idle',
    error: null,
  });

  return {
    getState: store.getState,
    subscribe: store.subscribe,
    setNewOrgName(newOrgName: string) {
      store.setState({ newOrgName, error: null });
    },
    selectOrganization(organizationId: string | null) {
      const { organizations } = store.getState();
      const match =
        organizationId !== null ? organizations.find((o) => o.id === organizationId) ?? null : null;
      store.setState({
        activeOrganizationId: organizationId,
        activeOrganization: match,
        error: null,
      });
      options.onSwitch?.(match);
    },
    async refresh(): Promise<readonly SeaAuthOrganization[]> {
      store.setState({ status: 'submitting', error: null });
      const res = await client.rbac.listOrganizations();
      if (res.error) {
        store.setState({ status: 'error', error: res.error.message });
        options.onError?.(res.error.message);
        return store.getState().organizations;
      }
      const normalized = res.data.organizations.map(normalizeOrganizationRecord);
      const currentActiveId = store.getState().activeOrganizationId;
      const nextActiveId =
        currentActiveId && normalized.some((o) => o.id === currentActiveId)
          ? currentActiveId
          : normalized[0]?.id ?? null;
      const nextActive =
        nextActiveId !== null ? normalized.find((o) => o.id === nextActiveId) ?? null : null;
      store.setState({
        organizations: normalized,
        activeOrganizationId: nextActiveId,
        activeOrganization: nextActive,
        status: 'success',
        error: null,
      });
      return normalized;
    },
    async createOrganization(explicitName?: string): Promise<SeaAuthOrganization | null> {
      const name = (explicitName ?? store.getState().newOrgName).trim();
      if (name.length < 2) {
        const message = 'Workspace name must be at least 2 characters.';
        store.setState({ status: 'error', error: message });
        options.onError?.(message);
        return null;
      }
      const slug = name
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-|-$/g, '');

      store.setState({ status: 'submitting', error: null });
      const res = await client.rbac.createOrganization({ name, slug });
      if (res.error) {
        store.setState({ status: 'error', error: res.error.message });
        options.onError?.(res.error.message);
        return null;
      }

      const rawOrg =
        res.data.organization && typeof res.data.organization === 'object'
          ? (res.data.organization as Record<string, unknown>)
          : res.data;
      const created = normalizeOrganizationRecord(rawOrg);
      const merged = created.id
        ? [...store.getState().organizations.filter((o) => o.id !== created.id), created]
        : store.getState().organizations;

      store.setState({
        organizations: merged,
        activeOrganizationId: created.id || store.getState().activeOrganizationId,
        activeOrganization: created.id ? created : store.getState().activeOrganization,
        newOrgName: '',
        status: 'success',
        error: null,
      });
      if (created.id) {
        options.onCreate?.(created);
        options.onSwitch?.(created);
      }
      return created;
    },
  };
}
