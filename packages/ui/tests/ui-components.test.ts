import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { SeaAuth, createMemoryAdapter } from 'sea-auth';
import { createAuthHandler } from '@sea-auth/http';
import { magicLinkPlugin } from '@sea-auth/magic-link';
import { emailOtpPlugin } from '@sea-auth/otp';
import { twoFactorPlugin, generateTotp, type TwoFactorExtension } from '@sea-auth/two-factor';
import { passkeyPlugin } from '@sea-auth/passkey';
import { rbacPlugin, createRbac, DEFAULT_SAAS_ROLES } from '@sea-auth/rbac';
import { createAuthClient } from '@sea-auth/client';
import { SeaAuthProvider } from '@sea-auth/react';
import {
  AuthView,
  MagicLinkForm,
  OrganizationSwitcher,
  OtpVerificationForm,
  PasskeyButton,
  PasskeyManager,
  SignInForm,
  SignUpForm,
  TwoFactorChallenge,
  createMagicLinkController,
  createOrganizationSwitcherController,
  createOtpController,
  createPasskeyController,
  createSignInController,
  createSignUpController,
  createTwoFactorController,
  evaluatePasswordStrength,
} from '../src/index';

function createMemoryClientFetch(handler: (req: Request) => Promise<Response>) {
  let cookieJar = '';
  return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url =
      input instanceof Request ? input.url : new URL(String(input), 'https://app.example.com').toString();
    const headers = new Headers(init?.headers);
    if (cookieJar && !headers.has('cookie')) {
      headers.set('cookie', cookieJar);
    }
    if (!headers.has('origin')) {
      headers.set('origin', 'https://app.example.com');
    }
    const req = new Request(url, { ...init, headers });
    const res = await handler(req);
    const setCookie = res.headers.get('set-cookie');
    if (setCookie) {
      const pair = setCookie.split(';')[0];
      if (pair) {
        cookieJar = pair.endsWith('=') ? '' : pair;
      }
    }
    return res;
  };
}

describe('@sea-auth/ui — Accessible SSR Components & End-to-End Headless Controllers', () => {
  it('renders WCAG AA compliant markup across all UI flows in styled and unstyled modes', () => {
    const client = createAuthClient({ baseURL: 'https://app.example.com' });

    const signInHtml = renderToStaticMarkup(
      createElement(SignInForm, {
        client,
        providers: ['google', 'github'],
        redirectTo: '/dashboard',
        showForgotPassword: true,
        onForgotPassword: () => {},
      })
    );
    expect(signInHtml).toContain('aria-labelledby=');
    expect(signInHtml).toContain('for="');
    expect(signInHtml).toContain('Continue with Google');
    expect(signInHtml).toContain('Continue with GitHub');
    expect(signInHtml).toContain('/api/auth/oauth/google/authorize?redirectTo=%2Fdashboard');
    expect(signInHtml).toContain('Forgot password?');

    // Unstyled mode strips default Tailwind classes cleanly
    const unstyledSignUpHtml = renderToStaticMarkup(
      createElement(SignUpForm, { client, unstyled: true, className: 'my-custom-signup' })
    );
    expect(unstyledSignUpHtml).toContain('class="my-custom-signup"');
    expect(unstyledSignUpHtml).not.toContain('bg-slate-900');
    expect(unstyledSignUpHtml).toContain('Password strength: Weak');

    const magicHtml = renderToStaticMarkup(
      createElement(MagicLinkForm, { client, initialToken: 'tok_demo' })
    );
    expect(magicHtml).toContain('Send Magic Link');
    expect(magicHtml).toContain('Verify Magic Link Token');

    const otpHtml = renderToStaticMarkup(
      createElement(OtpVerificationForm, { client, channel: 'phone', digits: 6 })
    );
    expect(otpHtml).toContain('Phone number (E.164)');

    const totpHtml = renderToStaticMarkup(
      createElement(TwoFactorChallenge, { client, challengeToken: 'ch_123' })
    );
    expect(totpHtml).toContain('Authenticator code');
    expect(totpHtml).toContain('Use a backup recovery code');

    const passkeyBtnHtml = renderToStaticMarkup(createElement(PasskeyButton, { client }));
    expect(passkeyBtnHtml).toContain('Sign in with Passkey');

    const passkeyMgrHtml = renderToStaticMarkup(
      createElement(PasskeyManager, {
        client,
        initialPasskeys: [{ id: 'pk_1', deviceName: 'YubiKey 5C', credentialId: 'cred_abcdef123456' }],
      })
    );
    expect(passkeyMgrHtml).toContain('YubiKey 5C');

    const orgHtml = renderToStaticMarkup(
      createElement(SeaAuthProvider, {
        client,
        autoFetch: false,
        children: createElement(OrganizationSwitcher, {
          initialOrganizations: [
            { id: 'org_1', name: 'Acme Corp', slug: 'acme-corp', roles: ['owner'], metadata: {} },
          ],
        }),
      })
    );
    expect(orgHtml).toContain('Acme Corp (owner)');
    expect(orgHtml).toContain('Tenant slug: acme-corp');

    const authViewHtml = renderToStaticMarkup(
      createElement(AuthView, { client, providers: ['google'], enablePasskey: true })
    );
    expect(authViewHtml).toContain('role="tablist"');
    expect(authViewHtml).toContain('role="tab"');
    expect(authViewHtml).toContain('role="tabpanel"');
    expect(authViewHtml).toContain('Sign in with Passkey');
  });

  it('drives all 7 authentication and multi-tenant flows end-to-end via headless controllers', async () => {
    let lastMagicToken = '';
    let lastOtpCode = '';
    const rbac = createRbac({ roles: DEFAULT_SAAS_ROLES });

    const auth = SeaAuth({
      appName: 'Sea UI Test App',
      secret: 'super-secret-ui-test-key-at-least-32-chars',
      trustedOrigins: ['https://app.example.com'],
      database: createMemoryAdapter(),
      plugins: [
        magicLinkPlugin({
          sendMagicLink: async ({ token }) => {
            lastMagicToken = token;
          },
        }),
        emailOtpPlugin({
          digits: 6,
          sendEmailOtp: async ({ code }) => {
            lastOtpCode = code;
          },
        }),
        twoFactorPlugin({ issuer: 'Sea UI App' }),
        passkeyPlugin({
          rpId: 'app.example.com',
          rpName: 'Sea UI Test App',
          expectedOrigins: ['https://app.example.com'],
        }),
        rbacPlugin({ rbac }),
      ],
    });
    await auth.init();

    const handler = createAuthHandler(auth);
    const client = createAuthClient({
      baseURL: 'https://app.example.com',
      fetch: createMemoryClientFetch(handler),
    });

    // 1. Password strength + Sign Up controller
    expect(evaluatePasswordStrength('short').label).toBe('Weak');
    expect(evaluatePasswordStrength('CorrectHorseBattery!2026').label).toBe('Strong');

    const signUpCtrl = createSignUpController(client, { requireName: true });
    signUpCtrl.setName('Ada Lovelace');
    signUpCtrl.setEmail('ada.ui@example.com');
    signUpCtrl.setPassword('CorrectHorseBattery!2026');
    const signUpRes = await signUpCtrl.submit();
    expect(signUpRes?.user.email).toBe('ada.ui@example.com');

    // 2. Organization Switcher controller
    const orgCtrl = createOrganizationSwitcherController(client);
    const createdOrg = await orgCtrl.createOrganization('Analytical Engines');
    expect(createdOrg?.slug).toBe('analytical-engines');
    expect(orgCtrl.getState().activeOrganization?.name).toBe('Analytical Engines');

    // 3. Two-Factor TOTP setup & backup recovery code challenge controller
    const twoFactorExt = auth.getExtension<TwoFactorExtension>('two-factor')!;
    const setupRes = await client.twoFactor.setup();
    expect(setupRes.error).toBeNull();
    const secret = setupRes.data?.secret as string;
    const { code: totpCode } = await generateTotp(secret);
    const verifySetupRes = await client.twoFactor.verifySetup({ code: totpCode });
    expect(verifySetupRes.error).toBeNull();
    const backupCodes = (verifySetupRes.data?.backupCodes ?? []) as string[];
    expect(backupCodes.length).toBeGreaterThan(0);

    const challenge = await twoFactorExt.createChallenge(signUpRes!.user.id);
    const twoFactorCtrl = createTwoFactorController(client, {
      challengeToken: challenge.challengeToken,
    });
    twoFactorCtrl.setMode('backup');
    twoFactorCtrl.setCode('short');
    expect(await twoFactorCtrl.submit()).toBeNull();
    expect(twoFactorCtrl.getState().error).toContain('backup recovery codes');

    twoFactorCtrl.setCode(backupCodes[0]!);
    const twoFactorRes = await twoFactorCtrl.submit();
    expect(twoFactorRes?.verified).toBe(true);

    // 4. Passkey controller enrollment
    const passkeyKeyPair = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify']
    );
    const spkiBuf = await crypto.subtle.exportKey('spki', passkeyKeyPair.publicKey);
    const spkiB64 = Buffer.from(spkiBuf).toString('base64url');
    const rpIdHash = new Uint8Array(
      await crypto.subtle.digest('SHA-256', new TextEncoder().encode('app.example.com'))
    );
    const regAuthData = new Uint8Array(37);
    regAuthData.set(rpIdHash, 0);
    regAuthData[32] = 0x1d;
    new DataView(regAuthData.buffer).setUint32(33, 1, false);

    const passkeyCtrl = createPasskeyController(client, {
      webAuthnRunner: {
        register: async (opts) => {
          const innerOptions = opts.options as { challenge: string };
          return {
            challengeId: opts.challengeId as string,
            credentialId: 'cred_ui_test_1',
            publicKeySpki: spkiB64,
            algorithm: -7,
            clientDataJSON: Buffer.from(
              JSON.stringify({
                type: 'webauthn.create',
                challenge: innerOptions.challenge,
                origin: 'https://app.example.com',
              })
            ).toString('base64url'),
            authenticatorData: Buffer.from(regAuthData).toString('base64url'),
          };
        },
      },
    });
    const enrolled = await passkeyCtrl.enroll('Studio MacBook');
    expect(enrolled).not.toBeNull();
    expect(passkeyCtrl.getState().passkeys.length).toBeGreaterThanOrEqual(1);

    // Sign out before testing Magic Link & Sign In controllers
    await client.signOut();

    // 5. Magic Link controller request & verify
    const magicCtrl = createMagicLinkController(client);
    magicCtrl.setEmail('ada.ui@example.com');
    expect(await magicCtrl.requestLink()).toBe(true);
    expect(lastMagicToken.length).toBeGreaterThan(10);
    const magicVerified = await magicCtrl.verifyToken(lastMagicToken);
    expect(magicVerified?.user.email).toBe('ada.ui@example.com');

    // 6. OTP controller send & verify
    const otpCtrl = createOtpController(client, { channel: 'email' });
    otpCtrl.setTarget('ada.ui@example.com');
    expect(await otpCtrl.sendCode()).toBe(true);
    expect(lastOtpCode.length).toBe(6);
    otpCtrl.setCode(lastOtpCode);
    const otpVerified = await otpCtrl.verifyCode();
    expect(otpVerified).not.toBeNull();
    expect(otpCtrl.getState().step).toBe('verified');

    // 7. Sign In controller validation & success
    await client.signOut();
    const signInCtrl = createSignInController(client);
    signInCtrl.setEmail('invalid-email');
    expect(await signInCtrl.submit()).toBeNull();
    expect(signInCtrl.getState().error).toContain('valid email');

    signInCtrl.setEmail('ada.ui@example.com');
    signInCtrl.setPassword('CorrectHorseBattery!2026');
    const signInRes = await signInCtrl.submit();
    expect(signInRes?.user.email).toBe('ada.ui@example.com');
    expect(signInCtrl.getOAuthUrl('google', '/app')).toContain('/oauth/google/authorize');

    await auth.destroy();
  });
});
