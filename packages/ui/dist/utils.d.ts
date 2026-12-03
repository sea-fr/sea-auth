import type { SeaAuthClient } from '@sea-auth/client';
import type { HeadlessController } from './controllers';
export declare function useResolvedSeaAuthClient(explicitClient?: SeaAuthClient): SeaAuthClient;
export declare function useControllerState<TState>(controller: HeadlessController<TState>): TState;
export declare function cx(unstyled: boolean | undefined, defaultClass: string, customClass?: string, extraClass?: string): string | undefined;
export declare const UI_TOKENS: {
    readonly card: 'w-full max-w-md rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 text-slate-900 dark:text-slate-100';
    readonly header: 'space-y-1.5 mb-5';
    readonly title: 'text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100';
    readonly description: 'text-sm text-slate-600 dark:text-slate-400';
    readonly form: 'space-y-4';
    readonly field: 'space-y-1.5';
    readonly label: 'block text-sm font-medium text-slate-700 dark:text-slate-300';
    readonly input: 'w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus-visible:ring-2 focus-visible:ring-[#176B87] dark:focus-visible:ring-[#70D6E8] focus-visible:border-[#176B87] disabled:opacity-60';
    readonly primaryButton: 'w-full inline-flex items-center justify-center rounded-lg bg-[#102D46] dark:bg-[#176B87] px-4 py-2.5 text-sm font-medium text-white hover:bg-[#174163] dark:hover:bg-[#1D82A3] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#176B87] focus-visible:ring-offset-2 disabled:opacity-60 disabled:cursor-not-allowed transition-colors cursor-pointer whitespace-nowrap';
    readonly secondaryButton: 'w-full inline-flex items-center justify-center rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-[#176B87] disabled:opacity-60 transition-colors cursor-pointer whitespace-nowrap';
    readonly errorAlert: 'rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/50 px-3.5 py-2.5 text-sm text-red-700 dark:text-red-300';
    readonly statusBanner: 'rounded-lg border border-teal-200 dark:border-teal-900/60 bg-teal-50 dark:bg-teal-950/40 px-3.5 py-2.5 text-sm text-teal-800 dark:text-teal-200';
};
//# sourceMappingURL=utils.d.ts.map