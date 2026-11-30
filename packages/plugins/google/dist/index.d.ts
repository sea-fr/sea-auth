import { type SeaAuthPlugin } from 'sea-auth';
import type { OAuthProviderConfig } from '@sea-auth/oauth';
export interface GoogleProviderOptions {
    readonly clientId: string;
    readonly clientSecret: string;
    readonly redirectUri: string;
    readonly scopes?: readonly string[];
    /** Optional Google Workspace hosted domain hint (`hd` param). */
    readonly hostedDomain?: string;
    readonly accessType?: 'online' | 'offline';
    readonly prompt?: 'none' | 'consent' | 'select_account';
}
export declare function createGoogleProvider(options: GoogleProviderOptions): OAuthProviderConfig;
export declare function googlePlugin(options: GoogleProviderOptions): SeaAuthPlugin<'google', GoogleProviderOptions, {
    readonly provider: OAuthProviderConfig;
}>;
//# sourceMappingURL=index.d.ts.map