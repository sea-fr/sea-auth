import { useId, useMemo, type FormEvent } from 'react';
import { createSignInController } from '../controllers';
import type { SignInFormProps } from '../types';
import { UI_TOKENS, cx, useControllerState, useResolvedSeaAuthClient } from '../utils';

function formatProviderName(provider: string): string {
  const normalized = provider.trim().toLowerCase();
  if (!normalized) return 'Provider';
  if (normalized === 'github') return 'GitHub';
  if (normalized === 'google') return 'Google';
  if (normalized === 'microsoft') return 'Microsoft';
  if (normalized === 'facebook') return 'Facebook';
  return normalized.charAt(0).toUpperCase() + normalized.slice(1);
}

export function SignInForm({
  client: explicitClient,
  title = 'Sign in to your account',
  description = 'Enter your credentials below to continue.',
  providers = [],
  redirectTo,
  showForgotPassword = false,
  onForgotPassword,
  onSuccess,
  onError,
  onOAuthRedirect,
  unstyled = false,
  className,
  classNames,
}: SignInFormProps) {
  const client = useResolvedSeaAuthClient(explicitClient);
  const controller = useMemo(
    () =>
      createSignInController(client, {
        ...(onSuccess ? { onSuccess } : {}),
        ...(onError ? { onError } : {}),
      }),
    [client, onError, onSuccess]
  );
  const state = useControllerState(controller);

  const headingId = useId();
  const emailId = useId();
  const passwordId = useId();
  const errorId = useId();

  const isPending = state.status === 'submitting';
  const hasError = state.error !== null;

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    await controller.submit();
  };

  return (
    <section
      aria-labelledby={headingId}
      className={cx(unstyled, UI_TOKENS.card, classNames?.root, className)}
    >
      <div className={cx(unstyled, UI_TOKENS.header, classNames?.header)}>
        <h2 id={headingId} className={cx(unstyled, UI_TOKENS.title, classNames?.title)}>
          {title}
        </h2>
        {description && (
          <p className={cx(unstyled, UI_TOKENS.description, classNames?.description)}>
            {description}
          </p>
        )}
      </div>

      {hasError && (
        <div
          id={errorId}
          role="alert"
          aria-live="assertive"
          className={cx(unstyled, `${UI_TOKENS.errorAlert} mb-4`, classNames?.errorAlert)}
        >
          {state.error}
        </div>
      )}

      <form
        onSubmit={handleSubmit}
        noValidate
        className={cx(unstyled, UI_TOKENS.form, classNames?.form)}
      >
        <div className={cx(unstyled, UI_TOKENS.field, classNames?.field)}>
          <label htmlFor={emailId} className={cx(unstyled, UI_TOKENS.label, classNames?.label)}>
            Email address
          </label>
          <input
            id={emailId}
            name="email"
            type="email"
            autoComplete="email"
            required
            value={state.email}
            onChange={(e) => controller.setEmail(e.target.value)}
            aria-invalid={hasError}
            aria-describedby={hasError ? errorId : undefined}
            disabled={isPending}
            placeholder="ada@example.com"
            className={cx(unstyled, UI_TOKENS.input, classNames?.input)}
          />
        </div>

        <div className={cx(unstyled, UI_TOKENS.field, classNames?.field)}>
          <div className={cx(unstyled, 'flex items-center justify-between gap-2')}>
            <label
              htmlFor={passwordId}
              className={cx(unstyled, UI_TOKENS.label, classNames?.label)}
            >
              Password
            </label>
            {showForgotPassword && onForgotPassword && (
              <button
                type="button"
                onClick={onForgotPassword}
                className={cx(
                  unstyled,
                  'text-xs font-medium text-[#176B87] dark:text-[#70D6E8] hover:underline cursor-pointer'
                )}
              >
                Forgot password?
              </button>
            )}
          </div>
          <input
            id={passwordId}
            name="password"
            type="password"
            autoComplete="current-password"
            required
            value={state.password}
            onChange={(e) => controller.setPassword(e.target.value)}
            aria-invalid={hasError}
            aria-describedby={hasError ? errorId : undefined}
            disabled={isPending}
            placeholder="Enter your password"
            className={cx(unstyled, UI_TOKENS.input, classNames?.input)}
          />
        </div>

        <button
          type="submit"
          disabled={isPending}
          aria-busy={isPending}
          className={cx(unstyled, UI_TOKENS.primaryButton, classNames?.submitButton)}
        >
          {isPending ? 'Signing in...' : 'Sign In'}
        </button>
      </form>

      {providers.length > 0 && (
        <div className={cx(unstyled, 'mt-5 space-y-3')}>
          <div
            className={cx(
              unstyled,
              'relative flex items-center justify-center text-xs text-slate-500 dark:text-slate-400',
              classNames?.divider
            )}
          >
            <span className={cx(unstyled, 'w-full border-t border-slate-200 dark:border-slate-800')} />
            <span className={cx(unstyled, 'px-3 bg-white dark:bg-slate-900 shrink-0')}>
              Or continue with
            </span>
            <span className={cx(unstyled, 'w-full border-t border-slate-200 dark:border-slate-800')} />
          </div>

          <div className={cx(unstyled, 'grid grid-cols-1 gap-2', classNames?.oauthList)}>
            {providers.map((provider) => {
              const authUrl = controller.getOAuthUrl(provider, redirectTo);
              return (
                <a
                  key={provider}
                  href={authUrl}
                  onClick={(e) => {
                    if (onOAuthRedirect) {
                      e.preventDefault();
                      onOAuthRedirect(authUrl, provider);
                    }
                  }}
                  className={cx(unstyled, UI_TOKENS.secondaryButton, classNames?.oauthButton)}
                >
                  Continue with {formatProviderName(provider)}
                </a>
              );
            })}
          </div>
        </div>
      )}
    </section>
  );
}
