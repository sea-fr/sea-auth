import { useId, useMemo, type FormEvent } from 'react';
import { createMagicLinkController } from '../controllers';
import type { MagicLinkFormProps } from '../types';
import { UI_TOKENS, cx, useControllerState, useResolvedSeaAuthClient } from '../utils';

export function MagicLinkForm({
  client: explicitClient,
  title = 'Sign in with a Magic Link',
  description = 'We will send a single-use sign-in link to your email.',
  redirectTo,
  initialToken,
  onLinkSent,
  onVerified,
  onError,
  unstyled = false,
  className,
}: MagicLinkFormProps) {
  const client = useResolvedSeaAuthClient(explicitClient);
  const controller = useMemo(
    () =>
      createMagicLinkController(client, {
        ...(initialToken !== undefined ? { initialToken } : {}),
        ...(redirectTo !== undefined ? { redirectTo } : {}),
        ...(onLinkSent ? { onLinkSent } : {}),
        ...(onVerified ? { onVerified } : {}),
        ...(onError ? { onError } : {}),
      }),
    [client, initialToken, onError, onLinkSent, onVerified, redirectTo]
  );
  const state = useControllerState(controller);

  const headingId = useId();
  const emailId = useId();
  const tokenId = useId();
  const errorId = useId();

  const isPending = state.status === 'submitting';
  const hasError = state.error !== null;

  const handleRequest = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    await controller.requestLink();
  };

  const handleVerify = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    await controller.verifyToken();
  };

  return (
    <section aria-labelledby={headingId} className={cx(unstyled, UI_TOKENS.card, className)}>
      <div className={cx(unstyled, UI_TOKENS.header)}>
        <h2 id={headingId} className={cx(unstyled, UI_TOKENS.title)}>
          {title}
        </h2>
        {description && <p className={cx(unstyled, UI_TOKENS.description)}>{description}</p>}
      </div>

      {hasError && (
        <div
          id={errorId}
          role="alert"
          aria-live="assertive"
          className={cx(unstyled, `${UI_TOKENS.errorAlert} mb-4`)}
        >
          {state.error}
        </div>
      )}

      {state.verified && (
        <div role="status" aria-live="polite" className={cx(unstyled, `${UI_TOKENS.statusBanner} mb-4`)}>
          Magic link verified. You are now signed in.
        </div>
      )}

      {state.linkSent && !state.verified && (
        <div role="status" aria-live="polite" className={cx(unstyled, `${UI_TOKENS.statusBanner} mb-4`)}>
          If an account exists for {state.email}, a sign-in link has been sent.
        </div>
      )}

      <form onSubmit={handleRequest} noValidate className={cx(unstyled, UI_TOKENS.form)}>
        <div className={cx(unstyled, UI_TOKENS.field)}>
          <label htmlFor={emailId} className={cx(unstyled, UI_TOKENS.label)}>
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
            className={cx(unstyled, UI_TOKENS.input)}
          />
        </div>

        <button
          type="submit"
          disabled={isPending}
          aria-busy={isPending}
          className={cx(unstyled, UI_TOKENS.primaryButton)}
        >
          {isPending ? 'Sending link...' : 'Send Magic Link'}
        </button>
      </form>

      {(state.linkSent || Boolean(state.token)) && !state.verified && (
        <form
          onSubmit={handleVerify}
          noValidate
          className={cx(unstyled, 'mt-5 pt-4 border-t border-slate-200 dark:border-slate-800 space-y-3')}
        >
          <div className={cx(unstyled, UI_TOKENS.field)}>
            <label htmlFor={tokenId} className={cx(unstyled, UI_TOKENS.label)}>
              Or paste verification token
            </label>
            <input
              id={tokenId}
              name="token"
              type="text"
              value={state.token}
              onChange={(e) => controller.setToken(e.target.value)}
              disabled={isPending}
              placeholder="Paste single-use token"
              className={cx(unstyled, UI_TOKENS.input)}
            />
          </div>
          <button
            type="submit"
            disabled={isPending}
            aria-busy={isPending}
            className={cx(unstyled, UI_TOKENS.secondaryButton)}
          >
            Verify Magic Link Token
          </button>
        </form>
      )}
    </section>
  );
}
