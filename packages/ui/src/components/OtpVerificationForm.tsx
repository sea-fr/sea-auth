import { useId, useMemo, type FormEvent } from 'react';
import { createOtpController } from '../controllers';
import type { OtpVerificationFormProps } from '../types';
import { UI_TOKENS, cx, useControllerState, useResolvedSeaAuthClient } from '../utils';

export function OtpVerificationForm({
  client: explicitClient,
  channel = 'email',
  purpose = 'sign-in',
  digits = 6,
  title = 'One-Time Passcode',
  description = 'Request and verify a temporary security code.',
  onVerified,
  onError,
  unstyled = false,
  className,
}: OtpVerificationFormProps) {
  const client = useResolvedSeaAuthClient(explicitClient);
  const controller = useMemo(
    () =>
      createOtpController(client, {
        channel,
        purpose,
        digits,
        ...(onVerified ? { onVerified } : {}),
        ...(onError ? { onError } : {}),
      }),
    [channel, client, digits, onError, onVerified, purpose]
  );
  const state = useControllerState(controller);

  const headingId = useId();
  const targetId = useId();
  const codeId = useId();
  const errorId = useId();

  const isPending = state.status === 'submitting';
  const hasError = state.error !== null;

  const handleSend = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    await controller.sendCode();
  };

  const handleVerify = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    await controller.verifyCode();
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

      {state.step === 'verified' && (
        <div role="status" aria-live="polite" className={cx(unstyled, `${UI_TOKENS.statusBanner} mb-4`)}>
          Verification code accepted.
        </div>
      )}

      {state.step === 'request' ? (
        <form onSubmit={handleSend} noValidate className={cx(unstyled, UI_TOKENS.form)}>
          <div className={cx(unstyled, UI_TOKENS.field)}>
            <label htmlFor={targetId} className={cx(unstyled, UI_TOKENS.label)}>
              {state.channel === 'email' ? 'Email address' : 'Phone number (E.164)'}
            </label>
            <input
              id={targetId}
              name="target"
              type={state.channel === 'email' ? 'email' : 'tel'}
              autoComplete={state.channel === 'email' ? 'email' : 'tel'}
              required
              value={state.target}
              onChange={(e) => controller.setTarget(e.target.value)}
              aria-invalid={hasError}
              aria-describedby={hasError ? errorId : undefined}
              disabled={isPending}
              placeholder={state.channel === 'email' ? 'ada@example.com' : '+14155552671'}
              className={cx(unstyled, UI_TOKENS.input)}
            />
          </div>

          <button
            type="submit"
            disabled={isPending}
            aria-busy={isPending}
            className={cx(unstyled, UI_TOKENS.primaryButton)}
          >
            {isPending ? 'Sending code...' : 'Send Verification Code'}
          </button>
        </form>
      ) : (
        <form onSubmit={handleVerify} noValidate className={cx(unstyled, UI_TOKENS.form)}>
          <div className={cx(unstyled, UI_TOKENS.field)}>
            <label htmlFor={codeId} className={cx(unstyled, UI_TOKENS.label)}>
              {digits}-digit code sent to {state.target}
            </label>
            <input
              id={codeId}
              name="otp"
              type="text"
              inputMode="numeric"
              autoComplete="one-time-code"
              maxLength={digits}
              required
              value={state.code}
              onChange={(e) => controller.setCode(e.target.value)}
              aria-invalid={hasError}
              aria-describedby={hasError ? errorId : undefined}
              disabled={isPending || state.step === 'verified'}
              placeholder={'0'.repeat(digits)}
              className={cx(unstyled, `${UI_TOKENS.input} font-mono tracking-widest`)}
            />
          </div>

          <div className={cx(unstyled, 'space-y-2')}>
            <button
              type="submit"
              disabled={isPending || state.step === 'verified'}
              aria-busy={isPending}
              className={cx(unstyled, UI_TOKENS.primaryButton)}
            >
              {isPending ? 'Verifying...' : 'Verify Code'}
            </button>
            {state.step !== 'verified' && (
              <button
                type="button"
                onClick={() => controller.resetToRequest()}
                className={cx(unstyled, UI_TOKENS.secondaryButton)}
              >
                Use a different {state.channel === 'email' ? 'email' : 'phone number'}
              </button>
            )}
          </div>
        </form>
      )}
    </section>
  );
}
