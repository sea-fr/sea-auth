import type { SeaAuthClient, SignInResponse, SignUpResponse } from '@sea-auth/client';
import type { SeaAuthOrganization } from '@sea-auth/react';
export type AuthControllerStatus = 'idle' | 'submitting' | 'success' | 'error';
export type OAuthProviderId = 'google' | 'github' | 'microsoft' | 'facebook' | (string & {});
export interface PasswordStrengthSummary {
    readonly score: 0 | 1 | 2 | 3 | 4;
    readonly label: 'Weak' | 'Fair' | 'Good' | 'Strong';
    readonly meetsMinimum: boolean;
}
export interface UiStyleProps {
    /**
     * Disables default Tailwind utility classes so you can supply 100% custom styling or CSS modules.
     */
    readonly unstyled?: boolean;
    /**
     * Extra class name applied to the root element.
     */
    readonly className?: string;
}
export interface SignInFormClassNames {
    readonly root?: string;
    readonly header?: string;
    readonly title?: string;
    readonly description?: string;
    readonly form?: string;
    readonly field?: string;
    readonly label?: string;
    readonly input?: string;
    readonly submitButton?: string;
    readonly divider?: string;
    readonly oauthList?: string;
    readonly oauthButton?: string;
    readonly errorAlert?: string;
}
export interface SignInFormProps extends UiStyleProps {
    readonly client?: SeaAuthClient;
    readonly title?: string;
    readonly description?: string;
    readonly providers?: readonly OAuthProviderId[];
    readonly redirectTo?: string;
    readonly showForgotPassword?: boolean;
    readonly onForgotPassword?: () => void;
    readonly onSuccess?: (result: SignInResponse) => void;
    readonly onError?: (message: string) => void;
    readonly onOAuthRedirect?: (url: string, provider: string) => void;
    readonly classNames?: SignInFormClassNames;
}
export interface SignUpFormClassNames {
    readonly root?: string;
    readonly form?: string;
    readonly field?: string;
    readonly label?: string;
    readonly input?: string;
    readonly meter?: string;
    readonly submitButton?: string;
    readonly errorAlert?: string;
    readonly statusBanner?: string;
}
export interface SignUpFormProps extends UiStyleProps {
    readonly client?: SeaAuthClient;
    readonly title?: string;
    readonly description?: string;
    readonly requireName?: boolean;
    readonly redirectTo?: string;
    readonly minPasswordLength?: number;
    readonly onSuccess?: (result: SignUpResponse) => void;
    readonly onError?: (message: string) => void;
    readonly classNames?: SignUpFormClassNames;
}
export interface MagicLinkFormProps extends UiStyleProps {
    readonly client?: SeaAuthClient;
    readonly title?: string;
    readonly description?: string;
    readonly redirectTo?: string;
    readonly initialToken?: string;
    readonly onLinkSent?: (email: string) => void;
    readonly onVerified?: (result: SignInResponse) => void;
    readonly onError?: (message: string) => void;
}
export type OtpChannel = 'email' | 'phone';
export interface OtpVerificationFormProps extends UiStyleProps {
    readonly client?: SeaAuthClient;
    readonly channel?: OtpChannel;
    readonly purpose?: string;
    readonly digits?: number;
    readonly title?: string;
    readonly description?: string;
    readonly onVerified?: (payload: Record<string, unknown>) => void;
    readonly onError?: (message: string) => void;
}
export interface TwoFactorChallengeProps extends UiStyleProps {
    readonly client?: SeaAuthClient;
    readonly challengeToken: string;
    readonly title?: string;
    readonly description?: string;
    readonly allowBackupCode?: boolean;
    readonly onVerified?: (payload: Record<string, unknown>) => void;
    readonly onError?: (message: string) => void;
}
export interface PasskeyCredentialPayload {
    readonly challengeId?: string;
    readonly credentialId: string;
    readonly publicKeySpki?: string;
    readonly algorithm?: number;
    readonly clientDataJSON: string;
    readonly authenticatorData: string;
    readonly signature?: string;
    readonly deviceName?: string;
}
export type WebAuthnPasskeyRunner = {
    readonly register?: (options: Record<string, unknown>) => Promise<PasskeyCredentialPayload>;
    readonly authenticate?: (options: Record<string, unknown>) => Promise<PasskeyCredentialPayload>;
};
export interface PasskeyButtonProps extends UiStyleProps {
    readonly client?: SeaAuthClient;
    readonly mode?: 'sign-in' | 'enroll';
    readonly email?: string;
    readonly deviceName?: string;
    readonly label?: string;
    readonly webAuthnRunner?: WebAuthnPasskeyRunner;
    readonly onSuccess?: (payload: Record<string, unknown>) => void;
    readonly onError?: (message: string) => void;
}
export interface PasskeyManagerProps extends UiStyleProps {
    readonly client?: SeaAuthClient;
    readonly webAuthnRunner?: WebAuthnPasskeyRunner;
    readonly initialPasskeys?: readonly Record<string, unknown>[];
    readonly onEnrolled?: (payload: Record<string, unknown>) => void;
}
export interface OrganizationSwitcherProps extends UiStyleProps {
    readonly client?: SeaAuthClient;
    readonly initialOrganizations?: readonly SeaAuthOrganization[];
    readonly initialActiveOrganizationId?: string | null;
    readonly allowCreate?: boolean;
    readonly onSwitch?: (organization: SeaAuthOrganization | null) => void;
    readonly onCreate?: (organization: SeaAuthOrganization) => void;
    readonly onError?: (message: string) => void;
}
export type AuthViewTab = 'sign-in' | 'sign-up' | 'magic-link';
export interface AuthViewProps extends UiStyleProps {
    readonly client?: SeaAuthClient;
    readonly defaultTab?: AuthViewTab;
    readonly enabledTabs?: readonly AuthViewTab[];
    readonly providers?: readonly OAuthProviderId[];
    readonly enablePasskey?: boolean;
    readonly redirectTo?: string;
    readonly onSignInSuccess?: (result: SignInResponse) => void;
    readonly onSignUpSuccess?: (result: SignUpResponse) => void;
}
//# sourceMappingURL=types.d.ts.map