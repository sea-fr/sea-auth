import type { SeaAuthClient, SignInResponse, SignUpResponse } from '@sea-auth/client';
import { type SeaAuthOrganization } from '@sea-auth/react';
import type { AuthControllerStatus, OtpChannel, PasswordStrengthSummary, WebAuthnPasskeyRunner } from './types';
export interface HeadlessController<TState> {
    readonly getState: () => TState;
    readonly subscribe: (listener: (state: TState) => void) => () => void;
}
/**
 * Evaluates password complexity locally for immediate UI strength feedback.
 */
export declare function evaluatePasswordStrength(password: string, minLength?: number): PasswordStrengthSummary;
export interface SignInControllerState {
    readonly email: string;
    readonly password: string;
    readonly status: AuthControllerStatus;
    readonly error: string | null;
    readonly result: SignInResponse | null;
}
export declare function createSignInController(client: SeaAuthClient, options?: {
    readonly onSuccess?: (result: SignInResponse) => void;
    readonly onError?: (message: string) => void;
}): {
    getState: () => SignInControllerState;
    subscribe: (listener: (next: SignInControllerState) => void) => () => void;
    setEmail(email: string): void;
    setPassword(password: string): void;
    getOAuthUrl(provider: string, redirectTo?: string): string;
    submit(): Promise<SignInResponse | null>;
};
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
export declare function createSignUpController(client: SeaAuthClient, options?: {
    readonly minPasswordLength?: number;
    readonly requireName?: boolean;
    readonly redirectTo?: string;
    readonly onSuccess?: (result: SignUpResponse) => void;
    readonly onError?: (message: string) => void;
}): {
    getState: () => SignUpControllerState;
    subscribe: (listener: (next: SignUpControllerState) => void) => () => void;
    setName(name: string): void;
    setEmail(email: string): void;
    setPassword(password: string): void;
    submit(): Promise<SignUpResponse | null>;
};
export interface MagicLinkControllerState {
    readonly email: string;
    readonly token: string;
    readonly linkSent: boolean;
    readonly verified: boolean;
    readonly status: AuthControllerStatus;
    readonly error: string | null;
}
export declare function createMagicLinkController(client: SeaAuthClient, options?: {
    readonly initialToken?: string;
    readonly redirectTo?: string;
    readonly onLinkSent?: (email: string) => void;
    readonly onVerified?: (result: SignInResponse) => void;
    readonly onError?: (message: string) => void;
}): {
    getState: () => MagicLinkControllerState;
    subscribe: (listener: (next: MagicLinkControllerState) => void) => () => void;
    setEmail(email: string): void;
    setToken(token: string): void;
    requestLink(): Promise<boolean>;
    verifyToken(explicitToken?: string): Promise<SignInResponse | null>;
};
export interface OtpControllerState {
    readonly channel: OtpChannel;
    readonly target: string;
    readonly code: string;
    readonly step: 'request' | 'verify' | 'verified';
    readonly status: AuthControllerStatus;
    readonly error: string | null;
}
export declare function createOtpController(client: SeaAuthClient, options?: {
    readonly channel?: OtpChannel;
    readonly purpose?: string;
    readonly digits?: number;
    readonly onVerified?: (payload: Record<string, unknown>) => void;
    readonly onError?: (message: string) => void;
}): {
    getState: () => OtpControllerState;
    subscribe: (listener: (next: OtpControllerState) => void) => () => void;
    setChannel(channel: OtpChannel): void;
    setTarget(target: string): void;
    setCode(code: string): void;
    resetToRequest(): void;
    sendCode(): Promise<boolean>;
    verifyCode(): Promise<Record<string, unknown> | null>;
};
export interface TwoFactorControllerState {
    readonly mode: 'totp' | 'backup';
    readonly code: string;
    readonly status: AuthControllerStatus;
    readonly error: string | null;
}
export declare function createTwoFactorController(client: SeaAuthClient, options: {
    readonly challengeToken: string;
    readonly onVerified?: (payload: Record<string, unknown>) => void;
    readonly onError?: (message: string) => void;
}): {
    getState: () => TwoFactorControllerState;
    subscribe: (listener: (next: TwoFactorControllerState) => void) => () => void;
    setMode(mode: 'totp' | 'backup'): void;
    setCode(code: string): void;
    submit(): Promise<Record<string, unknown> | null>;
};
export interface PasskeyControllerState {
    readonly status: AuthControllerStatus;
    readonly error: string | null;
    readonly passkeys: readonly Record<string, unknown>[];
}
export declare function createPasskeyController(client: SeaAuthClient, options?: {
    readonly webAuthnRunner?: WebAuthnPasskeyRunner;
    readonly onSuccess?: (payload: Record<string, unknown>) => void;
    readonly onError?: (message: string) => void;
}): {
    getState: () => PasskeyControllerState;
    subscribe: (listener: (next: PasskeyControllerState) => void) => () => void;
    loadPasskeys(): Promise<import("@sea-auth/client").AuthClientResult<{
        readonly passkeys: readonly Record<string, unknown>[];
    }>>;
    authenticate(email?: string): Promise<Record<string, unknown> | null>;
    enroll(deviceName?: string): Promise<Record<string, unknown> | null>;
};
export interface OrganizationSwitcherControllerState {
    readonly organizations: readonly SeaAuthOrganization[];
    readonly activeOrganizationId: string | null;
    readonly activeOrganization: SeaAuthOrganization | null;
    readonly newOrgName: string;
    readonly status: AuthControllerStatus;
    readonly error: string | null;
}
export declare function createOrganizationSwitcherController(client: SeaAuthClient, options?: {
    readonly initialOrganizations?: readonly SeaAuthOrganization[];
    readonly initialActiveOrganizationId?: string | null;
    readonly onSwitch?: (organization: SeaAuthOrganization | null) => void;
    readonly onCreate?: (organization: SeaAuthOrganization) => void;
    readonly onError?: (message: string) => void;
}): {
    getState: () => OrganizationSwitcherControllerState;
    subscribe: (listener: (next: OrganizationSwitcherControllerState) => void) => () => void;
    setNewOrgName(newOrgName: string): void;
    selectOrganization(organizationId: string | null): void;
    refresh(): Promise<readonly SeaAuthOrganization[]>;
    createOrganization(explicitName?: string): Promise<SeaAuthOrganization | null>;
};
//# sourceMappingURL=controllers.d.ts.map