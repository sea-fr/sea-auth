# `@sea-auth/ui`

Headless authentication state controllers and WCAG AA accessible, Tailwind-styled React 19 UI components built on `@sea-auth/client` and `@sea-auth/react`.

## Components & Headless Controllers

- `SignInForm` + `createSignInController` — Email/password authentication with OAuth provider buttons and accessible error alerts.
- `SignUpForm` + `createSignUpController` — Registration with client-side password strength metering and verification notice handling.
- `MagicLinkForm` + `createMagicLinkController` — Passwordless Magic Link request and token verification.
- `OtpVerificationForm` + `createOtpController` — Two-step Email or SMS OTP send & code verification.
- `TwoFactorChallenge` + `createTwoFactorController` — TOTP 6-digit authenticator challenge with backup recovery code toggle.
- `PasskeyButton` / `PasskeyManager` + `createPasskeyController` — FIDO2/WebAuthn passkey sign-in and credential enrollment.
- `OrganizationSwitcher` + `createOrganizationSwitcherController` — Multi-tenant `@sea-auth/rbac` workspace switcher & organization creation form.
- `AuthView` — Unified tabbed container combining Sign In, Sign Up, and Magic Link flows.

Every React component supports `unstyled` mode and `classNames` overrides for full visual customization, plus SSR rendering (`renderToStaticMarkup` / `renderToString`).
