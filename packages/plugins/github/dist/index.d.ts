import { type SeaAuthPlugin } from 'sea-auth';
import type { OAuthProviderConfig } from '@sea-auth/oauth';
export interface GitHubProviderOptions {
    readonly clientId: string;
    readonly clientSecret: string;
    readonly redirectUri: string;
    readonly scopes?: readonly string[];
}
export declare function createGitHubProvider(options: GitHubProviderOptions): OAuthProviderConfig;
export declare function githubPlugin(options: GitHubProviderOptions): SeaAuthPlugin<'github', GitHubProviderOptions, {
    readonly provider: OAuthProviderConfig;
}>;
//# sourceMappingURL=index.d.ts.map