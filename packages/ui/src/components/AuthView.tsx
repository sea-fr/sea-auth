import { useId, useState } from 'react';
import type { AuthViewProps, AuthViewTab } from '../types';
import { cx, UI_TOKENS, useResolvedSeaAuthClient } from '../utils';
import { MagicLinkForm } from './MagicLinkForm';
import { PasskeyButton } from './PasskeyComponents';
import { SignInForm } from './SignInForm';
import { SignUpForm } from './SignUpForm';

const TAB_LABELS: Record<AuthViewTab, string> = {
  'sign-in': 'Sign In',
  'sign-up': 'Sign Up',
  'magic-link': 'Magic Link',
};

export function AuthView({
  client: explicitClient,
  defaultTab = 'sign-in',
  enabledTabs = ['sign-in', 'sign-up', 'magic-link'],
  providers = [],
  enablePasskey = false,
  redirectTo,
  onSignInSuccess,
  onSignUpSuccess,
  unstyled = false,
  className,
}: AuthViewProps) {
  const client = useResolvedSeaAuthClient(explicitClient);
  const [activeTab, setActiveTab] = useState<AuthViewTab>(defaultTab);
  const tabListLabelId = useId();

  return (
    <div className={cx(unstyled, UI_TOKENS.card, className)}>
      <div
        role="tablist"
        aria-label="Authentication methods"
        aria-labelledby={tabListLabelId}
        className={cx(
          unstyled,
          'grid grid-cols-3 gap-1 p-1 mb-5 rounded-lg bg-slate-100 dark:bg-slate-800/80'
        )}
      >
        {enabledTabs.map((tab) => {
          const isSelected = activeTab === tab;
          return (
            <button
              key={tab}
              type="button"
              role="tab"
              aria-selected={isSelected}
              onClick={() => setActiveTab(tab)}
              className={cx(
                unstyled,
                `px-3 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                  isSelected
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`
              )}
            >
              {TAB_LABELS[tab]}
            </button>
          );
        })}
      </div>

      {activeTab === 'sign-in' && (
        <div role="tabpanel">
          <SignInForm
            client={client}
            providers={providers}
            {...(redirectTo !== undefined ? { redirectTo } : {})}
            {...(onSignInSuccess ? { onSuccess: onSignInSuccess } : {})}
            unstyled={unstyled}
            {...(!unstyled ? { classNames: { root: 'border-0 p-0 max-w-none' } } : {})}
          />
          {enablePasskey && (
            <div className={cx(unstyled, 'mt-3')}>
              <PasskeyButton client={client} unstyled={unstyled} />
            </div>
          )}
        </div>
      )}

      {activeTab === 'sign-up' && (
        <div role="tabpanel">
          <SignUpForm
            client={client}
            {...(redirectTo !== undefined ? { redirectTo } : {})}
            {...(onSignUpSuccess ? { onSuccess: onSignUpSuccess } : {})}
            unstyled={unstyled}
            {...(!unstyled ? { classNames: { root: 'border-0 p-0 max-w-none' } } : {})}
          />
        </div>
      )}

      {activeTab === 'magic-link' && (
        <div role="tabpanel">
          <MagicLinkForm
            client={client}
            {...(redirectTo !== undefined ? { redirectTo } : {})}
            {...(onSignInSuccess ? { onVerified: onSignInSuccess } : {})}
            unstyled={unstyled}
            {...(!unstyled ? { className: 'border-0 p-0 max-w-none' } : {})}
          />
        </div>
      )}
    </div>
  );
}
