import { useId, useMemo, useState } from 'react';
import { createPasskeyController } from '../controllers';
import type { PasskeyButtonProps, PasskeyManagerProps } from '../types';
import { UI_TOKENS, cx, useControllerState, useResolvedSeaAuthClient } from '../utils';

export function PasskeyButton({
  client: explicitClient,
  mode = 'sign-in',
  email,
  deviceName,
  label,
  webAuthnRunner,
  onSuccess,
  onError,
  unstyled = false,
  className,
}: PasskeyButtonProps) {
  const client = useResolvedSeaAuthClient(explicitClient);
  const controller = useMemo(
    () =>
      createPasskeyController(client, {
        ...(webAuthnRunner ? { webAuthnRunner } : {}),
        ...(onSuccess ? { onSuccess } : {}),
        ...(onError ? { onError } : {}),
      }),
    [client, onError, onSuccess, webAuthnRunner]
  );
  const state = useControllerState(controller);
  const isPending = state.status === 'submitting';

  const buttonText =
    label ?? (mode === 'enroll' ? 'Register New Passkey' : 'Sign in with Passkey');

  const handleClick = async () => {
    if (mode === 'enroll') {
      await controller.enroll(deviceName);
    } else {
      await controller.authenticate(email);
    }
  };

  return (
    <div className={cx(unstyled, 'space-y-2', className)}>
      <button
        type="button"
        onClick={() => void handleClick()}
        disabled={isPending}
        aria-busy={isPending}
        className={cx(unstyled, UI_TOKENS.secondaryButton)}
      >
        {isPending ? 'Waiting for passkey...' : buttonText}
      </button>
      {state.error && (
        <p role="alert" aria-live="assertive" className={cx(unstyled, UI_TOKENS.errorAlert)}>
          {state.error}
        </p>
      )}
    </div>
  );
}

export function PasskeyManager({
  client: explicitClient,
  webAuthnRunner,
  initialPasskeys = [],
  onEnrolled,
  unstyled = false,
  className,
}: PasskeyManagerProps) {
  const client = useResolvedSeaAuthClient(explicitClient);
  const [deviceName, setDeviceName] = useState('');
  const headingId = useId();
  const deviceInputId = useId();

  const controller = useMemo(
    () =>
      createPasskeyController(client, {
        ...(webAuthnRunner ? { webAuthnRunner } : {}),
        ...(onEnrolled ? { onSuccess: onEnrolled } : {}),
      }),
    [client, onEnrolled, webAuthnRunner]
  );
  const state = useControllerState(controller);
  const passkeys = state.passkeys.length > 0 ? state.passkeys : initialPasskeys;

  return (
    <section aria-labelledby={headingId} className={cx(unstyled, UI_TOKENS.card, className)}>
      <div className={cx(unstyled, UI_TOKENS.header)}>
        <h2 id={headingId} className={cx(unstyled, UI_TOKENS.title)}>
          Passkeys (WebAuthn / FIDO2)
        </h2>
        <p className={cx(unstyled, UI_TOKENS.description)}>
          Enroll hardware keys, Touch ID, or Face ID for phishing-resistant sign-in.
        </p>
      </div>

      <div className={cx(unstyled, 'space-y-4')}>
        <div className={cx(unstyled, UI_TOKENS.field)}>
          <label htmlFor={deviceInputId} className={cx(unstyled, UI_TOKENS.label)}>
            Device label (optional)
          </label>
          <input
            id={deviceInputId}
            type="text"
            value={deviceName}
            onChange={(e) => setDeviceName(e.target.value)}
            placeholder="MacBook Pro Touch ID"
            className={cx(unstyled, UI_TOKENS.input)}
          />
        </div>

        <PasskeyButton
          client={client}
          mode="enroll"
          deviceName={deviceName.trim() || 'Primary Passkey'}
          {...(webAuthnRunner ? { webAuthnRunner } : {})}
          {...(onEnrolled ? { onSuccess: onEnrolled } : {})}
          unstyled={unstyled}
        />

        {passkeys.length > 0 && (
          <ul
            aria-label="Enrolled passkeys"
            className={cx(
              unstyled,
              'divide-y divide-slate-200 dark:divide-slate-800 border-t border-slate-200 dark:border-slate-800 pt-2'
            )}
          >
            {passkeys.map((pk, idx) => (
              <li
                key={typeof pk.id === 'string' ? pk.id : String(idx)}
                className={cx(unstyled, 'py-2.5 flex items-center justify-between text-sm')}
              >
                <span className={cx(unstyled, 'font-medium text-slate-900 dark:text-slate-100')}>
                  {typeof pk.deviceName === 'string' ? pk.deviceName : 'Registered Passkey'}
                </span>
                <span className={cx(unstyled, 'font-mono text-xs text-slate-500 dark:text-slate-400')}>
                  {typeof pk.credentialId === 'string'
                    ? `${pk.credentialId.slice(0, 12)}...`
                    : 'FIDO2'}
                </span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </section>
  );
}
