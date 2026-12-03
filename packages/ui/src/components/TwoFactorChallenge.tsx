import { useId, useMemo, type FormEvent } from 'react';
import { createTwoFactorController } from '../controllers';
import type { TwoFactorChallengeProps } from '../types';
import { UI_TOKENS, cx, useControllerState, useResolvedSeaAuthClient } from '../utils';

export function TwoFactorChallenge({
  client: explicitClient,
  challengeToken,
  title = 'Two-Factor Authentication',
  description = 'Enter the 6-digit code from your authenticator app.',
  allowBackupCode = true,
  onVerified,
  onError,
  unstyled = false,
  className,
}: TwoFactorChallengeProps) {
  const client = useResolvedSeaAuthClient(explicitClient);
  const controller = useMemo(
    () =>
      createTwoFactorController(client, {
        challengeToken,
        ...(onVerified ? { onVerified } : {}),
        ...(onError ? { onError } : {}),
      }),
    [challengeToken, client, onError, onVerified]
  );
  const state = useControllerState(controller);

  const headingId = useId();
  const codeId = useId();
  const errorId = useId();

  const isPending = state.status === 'submitting';
  const hasError = state.error !== null;

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    await controller.submit();
  };

  return (
    <section aria-labelledby={headingId} className={cx(unstyled, UI_TOKENS.card, className)}>
      <div className={cx(unstyled, UI_TOKENS.header)}>
        <h2 id={headingId} className={cx(unstyled, UI_TOKENS.title)}>
          {title}
        </h2>
        <p className={cx(unstyled, UI_TOKENS.description)}>
          {state.mode === 'totp'
            ? description
            : 'Enter one of your single-use backup recovery codes.'}
        </p>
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

      {state.status === 'success' && (
        <div role="status" aria-live="polite" className={cx(unstyled, `${UI_TOKENS.statusBanner} mb-4`)}>
          Two-factor authentication verified.
        </div>
      )}

      <form onSubmit={handleSubmit} noValidate className={cx(unstyled, UI_TOKENS.form)}>
        <div className={cx(unstyled, UI_TOKENS.field)}>
          <label htmlFor={codeId} className={cx(unstyled, UI_TOKENS.label)}>
            {state.mode === 'totp' ? 'Authenticator code' : 'Backup recovery code'}
          </label>
          <input
            id={codeId}
            name="code"
            type="text"
            inputMode={state.mode === 'totp' ? 'numeric' : 'text'}
            autoComplete="one-time-code"
            maxLength={state.mode === 'totp' ? 6 : 32}
            required
            value={state.code}
            onChange={(e) => controller.setCode(e.target.value)}
            aria-invalid={hasError}
            aria-describedby={hasError ? errorId : undefined}
            disabled={isPending || state.status === 'success'}
            placeholder={state.mode === 'totp' ? '123456' : 'ABCD-EFGH'}
            className={cx(unstyled, `${UI_TOKENS.input} font-mono tracking-widest`)}
          />
        </div>

        <button
          type="submit"
          disabled={isPending || state.status === 'success'}
          aria-busy={isPending}
          className={cx(unstyled, UI_TOKENS.primaryButton)}
        >
          {isPending ? 'Verifying...' : 'Verify Challenge'}
        </button>

        {allowBackupCode && (
          <button
            type="button"
            onClick={() => controller.setMode(state.mode === 'totp' ? 'backup' : 'totp')}
            className={cx(unstyled, UI_TOKENS.secondaryButton)}
          >
            {state.mode === 'totp' ? 'Use a backup recovery code' : 'Use 6-digit authenticator code'}
          </button>
        )}
      </form>
    </section>
  );
}
