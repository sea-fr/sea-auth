export {
  createMagicLinkController,
  createOrganizationSwitcherController,
  createOtpController,
  createPasskeyController,
  createSignInController,
  createSignUpController,
  createTwoFactorController,
  evaluatePasswordStrength,
  type HeadlessController,
  type MagicLinkControllerState,
  type OrganizationSwitcherControllerState,
  type OtpControllerState,
  type PasskeyControllerState,
  type SignInControllerState,
  type SignUpControllerState,
  type TwoFactorControllerState,
} from './controllers';

export { AuthView } from './components/AuthView';
export { MagicLinkForm } from './components/MagicLinkForm';
export { OrganizationSwitcher } from './components/OrganizationSwitcher';
export { OtpVerificationForm } from './components/OtpVerificationForm';
export { PasskeyButton, PasskeyManager } from './components/PasskeyComponents';
export { SignInForm } from './components/SignInForm';
export { SignUpForm } from './components/SignUpForm';
export { TwoFactorChallenge } from './components/TwoFactorChallenge';

export type {
  AuthControllerStatus,
  AuthViewProps,
  AuthViewTab,
  MagicLinkFormProps,
  OAuthProviderId,
  OrganizationSwitcherProps,
  OtpChannel,
  OtpVerificationFormProps,
  PasskeyButtonProps,
  PasskeyCredentialPayload,
  PasskeyManagerProps,
  PasswordStrengthSummary,
  SignInFormClassNames,
  SignInFormProps,
  SignUpFormClassNames,
  SignUpFormProps,
  TwoFactorChallengeProps,
  UiStyleProps,
  WebAuthnPasskeyRunner,
} from './types';
