import { useId, useMemo, type FormEvent } from 'react';
import { createSignUpController } from '../controllers';
import type { SignUpFormProps } from '../types';
import { UI_TOKENS, cx, useControllerState, useResolvedSeaAuthClient } from '../utils';

export function SignUpForm({
  client: explicitClient,
  title = 'Create an account',
  description = 'Get started with your Sea Auth account.',
  requireName = false,
  redirectTo,
  minPasswordLength = 12,
  onSuccess,
  onError,
  unstyled = false,
  className,
  classNames,
}: SignUpFormProps) {
  const client = useResolvedSeaAuthClient(explicitClient);
  const controller = useMemo(
    () =>
      createSignUpController(client, {
        minPasswordLength,
        requireName,
        ...(redirectTo !== undefined ? { redirectTo } : {}),
        ...(onSuccess ? { onSuccess } : {}),
        ...(onError ? { onError } : {}),
      }),
    [client, minPasswordLength, onError, onSuccess, redirectTo, requireName]
  );
  const state = useControllerState(controller);

  const headingId = useId();
  const nameId = useId();
  const emailId = useId();
  const passwordId = useId();
  const strengthId = useId();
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
          className={cx(unstyled, `${UI_TOKENS.errorAlert} mb-4`, classNames?.errorAlert)}
        >
          {state.error}
        </div>
      )}

      {state.status === 'success' && (
        <div
          role="status"
          aria-live="polite"
          className={cx(unstyled, `${UI_TOKENS.statusBanner} mb-4`, classNames?.statusBanner)}
        >
          {state.requiresEmailVerification
            ? 'Account created. Please check your inbox to verify your email address.'
            : 'Account created and signed in.'}
        </div>
      )}

      <form
        onSubmit={handleSubmit}
        noValidate
        className={cx(unstyled, UI_TOKENS.form, classNames?.form)}
      >
        <div className={cx(unstyled, UI_TOKENS.field, classNames?.field)}>
          <label htmlFor={nameId} className={cx(unstyled, UI_TOKENS.label, classNames?.label)}>
            Full name {requireName ? '' : '(optional)'}
          </label>
          <input
            id={nameId}
            name="name"
            type="text"
            autoComplete="name"
            required={requireName}
            value={state.name}
            onChange={(e) => controller.setName(e.target.value)}
            disabled={isPending}
            placeholder="Ada Lovelace"
            className={cx(unstyled, UI_TOKENS.input, classNames?.input)}
          />
        </div>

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
          <label htmlFor={passwordId} className={cx(unstyled, UI_TOKENS.label, classNames?.label)}>
            Password
          </label>
          <input
            id={passwordId}
            name="password"
            type="password"
            autoComplete="new-password"
            required
            value={state.password}
            onChange={(e) => controller.setPassword(e.target.value)}
            aria-invalid={hasError}
            aria-describedby={hasError ? `${strengthId} ${errorId}` : strengthId}
            disabled={isPending}
            placeholder={`At least ${minPasswordLength} characters`}
            className={cx(unstyled, UI_TOKENS.input, classNames?.input)}
          />
          <p
            id={strengthId}
            className={cx(
              unstyled,
              'text-xs text-slate-600 dark:text-slate-400',
              classNames?.meter
            )}
          >
            Password strength: {state.strength.label}
          </p>
        </div>

        <button
          type="submit"
          disabled={isPending}
          aria-busy={isPending}
          className={cx(unstyled, UI_TOKENS.primaryButton, classNames?.submitButton)}
        >
          {isPending ? 'Creating account...' : 'Create Account'}
        </button>
      </form>
    </section>
  );
}
