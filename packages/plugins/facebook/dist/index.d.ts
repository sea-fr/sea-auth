import { type SeaAuthPlugin } from 'sea-auth';
import type { OAuthProviderConfig } from '@sea-auth/oauth';
export interface FacebookProviderOptions {
    readonly clientId: string;
    readonly clientSecret: string;
    readonly redirectUri: string;
    readonly graphVersion?: string;
    readonly scopes?: readonly string[];
}
export declare function createFacebookProvider(options: FacebookProviderOptions): OAuthProviderConfig;
export declare function facebookPlugin(options: FacebookProviderOptions): SeaAuthPlugin<'facebook', FacebookProviderOptions, {
    readonly provider: OAuthProviderConfig;
}>;
//# sourceMappingURL=index.d.ts.map