import { type SeaAuthPlugin } from 'sea-auth';
import type { OAuthProviderConfig } from '@sea-auth/oauth';
export interface MicrosoftProviderOptions {
    readonly clientId: string;
    readonly clientSecret: string;
    readonly redirectUri: string;
    /** Tenant ID, `'common'`, `'organizations'`, or `'consumers'`. Default: `'common'`. */
    readonly tenant?: string;
    readonly scopes?: readonly string[];
    readonly prompt?: 'login' | 'none' | 'consent' | 'select_account';
}
export declare function createMicrosoftProvider(options: MicrosoftProviderOptions): OAuthProviderConfig;
export declare function microsoftPlugin(options: MicrosoftProviderOptions): SeaAuthPlugin<'microsoft', MicrosoftProviderOptions, {
    readonly provider: OAuthProviderConfig;
}>;
//# sourceMappingURL=index.d.ts.map