---
title: "UI Components & Framework Hooks"
slug: "ui-component-kits"
category: "Client SDK & CLI"
version: "0.1.0"
canonical_url: "https://sea-auth.pages.dev/docs/ui-component-kits"
markdown_url: "https://sea-auth.pages.dev/docs/ui-component-kits.md"
topic_bundle: "https://sea-auth.pages.dev/llms-frontend.txt"
api_index: "https://sea-auth.pages.dev/api-index.json"
package: "@sea-auth/ui"
estimated_tokens: 2051
---
# UI Components & Framework Hooks

> Reactive framework bindings (@sea-auth/react, @sea-auth/svelte, @sea-auth/vue) plus WCAG AA headless and Tailwind-styled UI components (@sea-auth/ui).

- **Canonical URL**: https://sea-auth.pages.dev/docs/ui-component-kits
- **Markdown URL**: https://sea-auth.pages.dev/docs/ui-component-kits.md
- **Topic Bundle**: https://sea-auth.pages.dev/llms-frontend.txt
- **Category**: Client SDK & CLI
- **Package**: `@sea-auth/ui`
- **Package Contract**: https://sea-auth.pages.dev/packages/ui.md

## 1. Interactive UI Component Playground

Preview all 7 Sea Auth UI component flows interactively below, toggle between Tailwind-styled and unstyled headless DOM markup, and switch framework binding snippets across React 19, Svelte 5, and Vue 3.

> **Interactive Preview**: Sea Auth UI Component Kit Sandbox (https://sea-auth.pages.dev/docs/ui-component-kits)

## 2. Reactive Framework Packages (@sea-auth/react, @sea-auth/svelte, @sea-auth/vue)

| Package | Primary Exports | Target Ecosystem |
| --- | --- | --- |
| @sea-auth/react | SeaAuthProvider, useSeaAuth, useSession, useUser, useOrganization, usePermission | React 18/19, Next.js App Router (SSR initialUser/initialSession hydration) |
| @sea-auth/svelte | createSvelteAuth, createSessionStore, createUserStore, createOrganizationStore, createPermissionStore | Svelte 4/5 Runes, SvelteKit & Seakit (@sea/kit) |
| @sea-auth/vue | createSeaAuthPlugin, provideSeaAuth, runWithSeaAuth, useSeaAuth, useSession, useUser, useOrganization, usePermission | Vue 3 Composition API & Nuxt SSR |
| @sea-auth/ui | AuthView, SignInForm, SignUpForm, MagicLinkForm, OtpVerificationForm, TwoFactorChallenge, PasskeyButton, PasskeyManager, OrganizationSwitcher + Headless Controllers | Accessible React 19 components + Framework-agnostic state machines |

## 3. Headless Controllers & Accessibility Contracts

- Every form associates explicit <label htmlFor> and <input id> pairs generated with React useId().
- Validation and server errors announce automatically via role="alert", aria-invalid, and aria-describedby.
- Pass unstyled={true} or override specific slot styles via classNames to adapt components to any design system without CSS specificity battles.
- Headless controllers (createSignInController, createOtpController, createOrganizationSwitcherController, etc.) run identically in Node, Svelte, Vue, or React Native.

## Verified Exports & Anti-Hallucination Guardrails

- ONLY import symbols that appear in the Verified Exports list or in https://sea-auth.pages.dev/api-index.json.
- NEVER use subpath imports such as "sea-auth/client", "sea-auth/react", or "sea-auth/adapters/*"; every Sea Auth package exports exclusively from its package root (".").
- NEVER mix Better Auth (`betterAuth()`, `auth.api.getSession`), NextAuth (`NextAuth()`), or Lucia (`new Lucia()`) APIs into Sea Auth code.
- For this topic, install and import directly from `@sea-auth/ui` (v0.1.0).
- Verified symbols for this page: `AuthView`, `createMagicLinkController`, `createOrganizationSwitcherController`, `createOtpController`, `createPasskeyController`, `createSignInController`, `createSignUpController`, `createTwoFactorController`, `evaluatePasswordStrength`, `MagicLinkForm`, `OrganizationSwitcher`, `OtpVerificationForm` (+5 more in /api-index.json).
- Use `createAuthClient` from `@sea-auth/client` (NOT `createSeaAuthClient`) and `useSeaAuth` from `@sea-auth/react` (NOT `useAuth`).

### Verified Runtime Exports from `@sea-auth/ui@0.1.0` (extracted from `.d.ts`)

| Symbol | Kind | Signature |
| --- | --- | --- |
| `AuthView` | `function` | `function AuthView({ client: explicitClient, defaultTab, enabledTabs, providers, enablePasskey, redirectTo, onSignInSuccess, onSignUpSuccess, unstyled, className, }: AuthViewProps): import("react").JSX.Element` |
| `createMagicLinkController` | `function` | `function createMagicLinkController(client: SeaAuthClient, options?: { readonly initialToken?: string; readonly redirectTo?: string; readonly onLinkSent?: (email: string) => void; readonly onVerified?: (result: SignInRes…` |
| `createOrganizationSwitcherController` | `function` | `function createOrganizationSwitcherController(client: SeaAuthClient, options?: { readonly initialOrganizations?: readonly SeaAuthOrganization[]; readonly initialActiveOrganizationId?: string \| null; readonly onSwitch?: …` |
| `createOtpController` | `function` | `function createOtpController(client: SeaAuthClient, options?: { readonly channel?: OtpChannel; readonly purpose?: string; readonly digits?: number; readonly onVerified?: (payload: Record<string, unknown>) => void; reado…` |
| `createPasskeyController` | `function` | `function createPasskeyController(client: SeaAuthClient, options?: { readonly webAuthnRunner?: WebAuthnPasskeyRunner; readonly onSuccess?: (payload: Record<string, unknown>) => void; readonly onError?: (message: string) …` |
| `createSignInController` | `function` | `function createSignInController(client: SeaAuthClient, options?: { readonly onSuccess?: (result: SignInResponse) => void; readonly onError?: (message: string) => void; }): { getState: () => SignInControllerState; subscr…` |
| `createSignUpController` | `function` | `function createSignUpController(client: SeaAuthClient, options?: { readonly minPasswordLength?: number; readonly requireName?: boolean; readonly redirectTo?: string; readonly onSuccess?: (result: SignUpResponse) => void…` |
| `createTwoFactorController` | `function` | `function createTwoFactorController(client: SeaAuthClient, options: { readonly challengeToken: string; readonly onVerified?: (payload: Record<string, unknown>) => void; readonly onError?: (message: string) => void; }): {…` |
| `evaluatePasswordStrength` | `function` | `function evaluatePasswordStrength(password: string, minLength?: number): PasswordStrengthSummary` |
| `MagicLinkForm` | `function` | `function MagicLinkForm({ client: explicitClient, title, description, redirectTo, initialToken, onLinkSent, onVerified, onError, unstyled, className, }: MagicLinkFormProps): import("react").JSX.Element` |
| `OrganizationSwitcher` | `function` | `function OrganizationSwitcher({ client: explicitClient, initialOrganizations, initialActiveOrganizationId, allowCreate, onSwitch, onCreate, onError, unstyled, className, }: OrganizationSwitcherProps): import("react").JS…` |
| `OtpVerificationForm` | `function` | `function OtpVerificationForm({ client: explicitClient, channel, purpose, digits, title, description, onVerified, onError, unstyled, className, }: OtpVerificationFormProps): import("react").JSX.Element` |
| `PasskeyButton` | `function` | `function PasskeyButton({ client: explicitClient, mode, email, deviceName, label, webAuthnRunner, onSuccess, onError, unstyled, className, }: PasskeyButtonProps): import("react").JSX.Element` |
| `PasskeyManager` | `function` | `function PasskeyManager({ client: explicitClient, webAuthnRunner, initialPasskeys, onEnrolled, unstyled, className, }: PasskeyManagerProps): import("react").JSX.Element` |
| `SignInForm` | `function` | `function SignInForm({ client: explicitClient, title, description, providers, redirectTo, showForgotPassword, onForgotPassword, onSuccess, onError, onOAuthRedirect, unstyled, className, classNames, }: SignInFormProps): i…` |
| `SignUpForm` | `function` | `function SignUpForm({ client: explicitClient, title, description, requireName, redirectTo, minPasswordLength, onSuccess, onError, unstyled, className, classNames, }: SignUpFormProps): import("react").JSX.Element` |
| `TwoFactorChallenge` | `function` | `function TwoFactorChallenge({ client: explicitClient, challengeToken, title, description, allowBackupCode, onVerified, onError, unstyled, className, }: TwoFactorChallengeProps): import("react").JSX.Element` |
