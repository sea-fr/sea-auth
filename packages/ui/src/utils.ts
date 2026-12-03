import { useSyncExternalStore } from 'react';
import type { SeaAuthClient } from '@sea-auth/client';
import { useOptionalSeaAuthContext } from '@sea-auth/react';
import type { HeadlessController } from './controllers';

export function useResolvedSeaAuthClient(explicitClient?: SeaAuthClient): SeaAuthClient {
  const ctx = useOptionalSeaAuthContext();
  const resolved = explicitClient ?? ctx?.client;
  if (!resolved) {
    throw new Error(
      'Sea Auth UI components require either a `client` prop or an ancestor `<SeaAuthProvider client={...}>`.'
    );
  }
  return resolved;
}

export function useControllerState<TState>(controller: HeadlessController<TState>): TState {
  return useSyncExternalStore(
    controller.subscribe,
    controller.getState,
    controller.getState
  );
}

export function cx(
  unstyled: boolean | undefined,
  defaultClass: string,
  customClass?: string,
  extraClass?: string
): string | undefined {
  const parts: string[] = [];
  if (!unstyled && defaultClass) {
    parts.push(defaultClass);
  }
  if (customClass) {
    parts.push(customClass);
  }
  if (extraClass) {
    parts.push(extraClass);
  }
  return parts.length > 0 ? parts.join(' ') : undefined;
}

export const UI_TOKENS = {
  card: 'w-full max-w-md rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 text-slate-900 dark:text-slate-100',
  header: 'space-y-1.5 mb-5',
  title: 'text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100',
  description: 'text-sm text-slate-600 dark:text-slate-400',
  form: 'space-y-4',
  field: 'space-y-1.5',
  label: 'block text-sm font-medium text-slate-700 dark:text-slate-300',
  input:
    'w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus-visible:ring-2 focus-visible:ring-[#176B87] dark:focus-visible:ring-[#70D6E8] focus-visible:border-[#176B87] disabled:opacity-60',
  primaryButton:
    'w-full inline-flex items-center justify-center rounded-lg bg-[#102D46] dark:bg-[#176B87] px-4 py-2.5 text-sm font-medium text-white hover:bg-[#174163] dark:hover:bg-[#1D82A3] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#176B87] focus-visible:ring-offset-2 disabled:opacity-60 disabled:cursor-not-allowed transition-colors cursor-pointer whitespace-nowrap',
  secondaryButton:
    'w-full inline-flex items-center justify-center rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-[#176B87] disabled:opacity-60 transition-colors cursor-pointer whitespace-nowrap',
  errorAlert:
    'rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/50 px-3.5 py-2.5 text-sm text-red-700 dark:text-red-300',
  statusBanner:
    'rounded-lg border border-teal-200 dark:border-teal-900/60 bg-teal-50 dark:bg-teal-950/40 px-3.5 py-2.5 text-sm text-teal-800 dark:text-teal-200',
} as const;
