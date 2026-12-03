import { useId, useMemo, type FormEvent } from 'react';
import { createOrganizationSwitcherController } from '../controllers';
import type { OrganizationSwitcherProps } from '../types';
import { UI_TOKENS, cx, useControllerState, useResolvedSeaAuthClient } from '../utils';

export function OrganizationSwitcher({
  client: explicitClient,
  initialOrganizations = [],
  initialActiveOrganizationId,
  allowCreate = true,
  onSwitch,
  onCreate,
  onError,
  unstyled = false,
  className,
}: OrganizationSwitcherProps) {
  const client = useResolvedSeaAuthClient(explicitClient);
  const controller = useMemo(
    () =>
      createOrganizationSwitcherController(client, {
        initialOrganizations,
        ...(initialActiveOrganizationId !== undefined ? { initialActiveOrganizationId } : {}),
        ...(onSwitch ? { onSwitch } : {}),
        ...(onCreate ? { onCreate } : {}),
        ...(onError ? { onError } : {}),
      }),
    [client, initialActiveOrganizationId, initialOrganizations, onCreate, onError, onSwitch]
  );
  const state = useControllerState(controller);

  const headingId = useId();
  const selectId = useId();
  const createInputId = useId();
  const errorId = useId();

  const isPending = state.status === 'submitting';
  const hasError = state.error !== null;

  const handleCreate = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    await controller.createOrganization();
  };

  return (
    <section aria-labelledby={headingId} className={cx(unstyled, UI_TOKENS.card, className)}>
      <div className={cx(unstyled, UI_TOKENS.header)}>
        <h2 id={headingId} className={cx(unstyled, UI_TOKENS.title)}>
          Organization Workspace
        </h2>
        <p className={cx(unstyled, UI_TOKENS.description)}>
          Switch active multi-tenant workspace or create a new organization.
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

      <div className={cx(unstyled, 'space-y-4')}>
        <div className={cx(unstyled, UI_TOKENS.field)}>
          <label htmlFor={selectId} className={cx(unstyled, UI_TOKENS.label)}>
            Active workspace
          </label>
          <select
            id={selectId}
            value={state.activeOrganizationId ?? ''}
            onChange={(e) => controller.selectOrganization(e.target.value || null)}
            aria-describedby={hasError ? errorId : undefined}
            className={cx(unstyled, UI_TOKENS.input)}
          >
            {state.organizations.length === 0 ? (
              <option value="">No organizations yet</option>
            ) : (
              state.organizations.map((org) => (
                <option key={org.id} value={org.id}>
                  {org.name} ({org.roles.join(', ') || 'member'})
                </option>
              ))
            )}
          </select>
        </div>

        {state.activeOrganization && (
          <p className={cx(unstyled, 'text-xs font-mono text-slate-600 dark:text-slate-400')}>
            Tenant slug: {state.activeOrganization.slug} · Roles:{' '}
            {state.activeOrganization.roles.join(', ') || 'member'}
          </p>
        )}

        {allowCreate && (
          <form
            onSubmit={handleCreate}
            noValidate
            className={cx(
              unstyled,
              'pt-4 border-t border-slate-200 dark:border-slate-800 space-y-3'
            )}
          >
            <div className={cx(unstyled, UI_TOKENS.field)}>
              <label htmlFor={createInputId} className={cx(unstyled, UI_TOKENS.label)}>
                New organization name
              </label>
              <input
                id={createInputId}
                type="text"
                value={state.newOrgName}
                onChange={(e) => controller.setNewOrgName(e.target.value)}
                disabled={isPending}
                placeholder="Acme Engineering"
                className={cx(unstyled, UI_TOKENS.input)}
              />
            </div>

            <button
              type="submit"
              disabled={isPending}
              aria-busy={isPending}
              className={cx(unstyled, UI_TOKENS.secondaryButton)}
            >
              {isPending ? 'Creating workspace...' : 'Create Organization'}
            </button>
          </form>
        )}
      </div>
    </section>
  );
}
