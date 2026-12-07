---
title: "Magic Link, OTP, Two-Factor & Passkeys"
slug: "passwordless-and-mfa"
category: "Plugins"
version: "0.1.0"
canonical_url: "https://sea-auth.pages.dev/docs/passwordless-and-mfa"
markdown_url: "https://sea-auth.pages.dev/docs/passwordless-and-mfa.md"
topic_bundle: "https://sea-auth.pages.dev/llms-plugins.txt"
api_index: "https://sea-auth.pages.dev/api-index.json"
package: "@sea-auth/two-factor"
estimated_tokens: 2020
---
# Magic Link, OTP, Two-Factor & Passkeys

> Complete server configuration and client SDK flows for Magic Links, Email/Phone OTP, RFC 6238 TOTP 2FA with backup codes, and WebAuthn Passkeys.

- **Canonical URL**: https://sea-auth.pages.dev/docs/passwordless-and-mfa
- **Markdown URL**: https://sea-auth.pages.dev/docs/passwordless-and-mfa.md
- **Topic Bundle**: https://sea-auth.pages.dev/llms-plugins.txt
- **Category**: Plugins
- **Package**: `@sea-auth/two-factor`
- **Package Contract**: https://sea-auth.pages.dev/packages/two-factor.md

## 1. Magic Link & Email/Phone OTP (Server + Client Flow)

```ts
// File: src/auth-passwordless.ts
import { magicLinkPlugin } from '@sea-auth/magic-link';
import { emailOtpPlugin, phoneOtpPlugin } from '@sea-auth/otp';
import { authClient } from './auth-client';

// Server plugin registration:
export const passwordlessPlugins = [
  magicLinkPlugin({
    expiresInSeconds: 900,
    sendMagicLink: async ({ email, token, url }) => {
      await sendEmail({ to: email, subject: 'Sign in to Acme', text: url });
    },
  }),
  emailOtpPlugin({
    digits: 6,
    maxAttempts: 5,
    sendOtp: async ({ target, code }) => {
      await sendEmail({ to: target, subject: 'Your verification code', text: code });
    },
  }),
  phoneOtpPlugin({
    digits: 6,
    sendOtp: async ({ target, code }) => {
      await sendSms({ to: target, body: `Your security code is ${code}` });
    },
  }),
];

// Client SDK usage:
// 1. Request & verify Magic Link
await authClient.magicLink.request({ email: 'ada@example.com', redirectTo: '/dashboard' });
await authClient.magicLink.verify({ token: tokenFromUrlQuery });

// 2. Request & verify Email or Phone OTP
await authClient.otp.sendEmail({ email: 'ada@example.com', purpose: 'sign-in' });
await authClient.otp.verifyEmail({ email: 'ada@example.com', code: '482910', purpose: 'sign-in' });
```

## 2. Two-Factor Authentication (TOTP Setup, 2-Step Login & Backup Codes)

@sea-auth/two-factor encrypts TOTP secrets at rest with AES-256-GCM derived from SEA_AUTH_SECRET, prevents same-step replay attacks, and issues 10 single-use SHA-256 hashed backup recovery codes upon confirmation.

```ts
// File: src/two-factor-flow.ts
import { twoFactorPlugin, type TwoFactorExtension } from '@sea-auth/two-factor';
import { authClient } from './auth-client';
import { auth } from './auth';

// Step A (Authenticated User): Initiate TOTP enrollment -> returns { secret, uri } for QR code
const setupRes = await authClient.twoFactor.setup();
// Render setupRes.data.uri as QR code in Authenticator app

// Step B: Confirm first 6-digit code -> enables 2FA and returns 10 single-use backupCodes
const confirmed = await authClient.twoFactor.verifySetup({ code: '123456' });
// Display confirmed.data.backupCodes (e.g. ["ABCD-EFGH", ...]) for the user to save

// Step C (Login Challenge): Issue a challengeToken on primary password verification,
// then verify either a 6-digit TOTP code OR a backup recovery code:
const twoFactor = auth.getExtension<TwoFactorExtension>('two-factor')!;
const challenge = await twoFactor.createChallenge(userId);

const sessionRes = await authClient.twoFactor.verify({
  challengeToken: challenge.challengeToken,
  code: '123456', // Accepts 6-digit TOTP or backup code "ABCD-EFGH"
});
```

## 3. Passkeys (WebAuthn / FIDO2 Registration & Sign-In Ceremony)

@sea-auth/passkey verifies ES256 (-7) and RS256 (-257) Web Crypto signatures, rpIdHash, user presence/verification flags, and monotonic signCount clone detection.

```ts
// File: src/passkey-flow.ts
import { passkeyPlugin } from '@sea-auth/passkey';
import { authClient } from './auth-client';

// Server plugin configuration:
export const passkey = passkeyPlugin({
  rpId: 'app.example.com',
  rpName: 'Acme Cloud',
  expectedOrigins: ['https://app.example.com'],
  userVerification: 'preferred',
});

// Client Registration Ceremony (while signed in):
// 1. Fetch challenge & PublicKeyCredentialCreationOptions from /api/auth/passkey/register/options
const regOpts = await authClient.passkey.getRegistrationOptions();
// 2. Pass options to navigator.credentials.create({ publicKey }) in the browser,
//    then submit the encoded credential response to /api/auth/passkey/register/verify:
await authClient.passkey.verifyRegistration({
  challengeId: regOpts.data?.challengeId,
  credentialId: encodedCredentialId,
  publicKeySpki: encodedPublicKeySpki,
  algorithm: -7, // -7 (ES256) or -257 (RS256)
  clientDataJSON: encodedClientDataJSON,
  authenticatorData: encodedAuthenticatorData,
  deviceName: 'MacBook Touch ID',
});

// Client Sign-In Ceremony:
// 1. Fetch assertion challenge from /api/auth/passkey/authenticate/options
const authOpts = await authClient.passkey.getAuthenticationOptions();
// 2. Pass to navigator.credentials.get({ publicKey }) and verify to receive a full session cookie:
await authClient.passkey.verifyAuthentication({
  challengeId: authOpts.data?.challengeId,
  credentialId: encodedCredentialId,
  clientDataJSON: encodedClientDataJSON,
  authenticatorData: encodedAuthenticatorData,
  signature: encodedSignature,
});
```

## Verified Exports & Anti-Hallucination Guardrails

- ONLY import symbols that appear in the Verified Exports list or in https://sea-auth.pages.dev/api-index.json.
- NEVER use subpath imports such as "sea-auth/client", "sea-auth/react", or "sea-auth/adapters/*"; every Sea Auth package exports exclusively from its package root (".").
- NEVER mix Better Auth (`betterAuth()`, `auth.api.getSession`), NextAuth (`NextAuth()`), or Lucia (`new Lucia()`) APIs into Sea Auth code.
- For this topic, install and import directly from `@sea-auth/two-factor` (v0.1.0).
- Verified symbols for this page: `buildTotpUri`, `createMemoryTwoFactorStore`, `decodeBase32`, `decryptTotpSecret`, `encodeBase32`, `encryptTotpSecret`, `generateHotp`, `generateTotp`, `generateTotpSecret`, `twoFactorPlugin`, `verifyTotp`.

### Verified Runtime Exports from `@sea-auth/two-factor@0.1.0` (extracted from `.d.ts`)

| Symbol | Kind | Signature |
| --- | --- | --- |
| `buildTotpUri` | `function` | `function buildTotpUri(params: { readonly issuer: string; readonly accountName: string; readonly secret: string; readonly digits?: 6 \| 8; readonly period?: number; readonly algorithm?: TotpAlgorithm; }): string` |
| `createMemoryTwoFactorStore` | `function` | `function createMemoryTwoFactorStore(): TwoFactorStore` |
| `decodeBase32` | `function` | `function decodeBase32(input: string): Uint8Array` |
| `decryptTotpSecret` | `function` | `function decryptTotpSecret(ciphertext: string, masterSecret: string): Promise<string>` |
| `encodeBase32` | `function` | `function encodeBase32(bytes: Uint8Array): string` |
| `encryptTotpSecret` | `function` | `function encryptTotpSecret(plaintextSecret: string, masterSecret: string): Promise<string>` |
| `generateHotp` | `function` | `function generateHotp(secretBase32: string, counter: number, options?: { readonly digits?: 6 \| 8; readonly algorithm?: TotpAlgorithm; }): Promise<string>` |
| `generateTotp` | `function` | `function generateTotp(secretBase32: string, options?: TotpOptions): Promise<{ readonly code: string; readonly step: number; }>` |
| `generateTotpSecret` | `function` | `function generateTotpSecret(byteLength?: number): string` |
| `twoFactorPlugin` | `function` | `function twoFactorPlugin(options?: TwoFactorPluginOptions): SeaAuthPlugin<'two-factor', TwoFactorPluginOptions, TwoFactorExtension>` |
| `verifyTotp` | `function` | `function verifyTotp(secretBase32: string, candidateCode: string, options?: TotpOptions & { readonly window?: number; }): Promise<{ readonly valid: boolean; readonly step?: number; }>` |
