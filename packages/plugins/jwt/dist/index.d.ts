import { type SeaAuthPlugin } from 'sea-auth';
import type { JwtExtension, JwtPluginOptions, JwtSigningAlgorithm } from './types';
declare module 'sea-auth' {
    interface SeaAuthCustomEvents {
        'jwt:issued': {
            readonly jti: string;
            readonly subject: string;
            readonly kid: string;
            readonly alg: JwtSigningAlgorithm;
            readonly expiresAt: number;
            readonly timestamp: number;
        };
        'jwt:verified': {
            readonly jti: string;
            readonly subject: string;
            readonly timestamp: number;
        };
        'jwt:rejected': {
            readonly reason: string;
            readonly timestamp: number;
        };
        'jwt:key_rotated': {
            readonly newKid: string;
            readonly previousKid?: string;
            readonly alg: JwtSigningAlgorithm;
            readonly timestamp: number;
        };
    }
}
export { assertSafeJwksUrl, createRemoteJwksVerifier, generateManagedSigningKey, signJwtAccessToken, verifyJwtAccessToken, } from './crypto-jwt';
export { createMemoryJwtKeyStore } from './store';
export type { IssueJwtInput, IssueJwtResult, JwksDocument, JwtAccessTokenClaims, JwtExtension, JwtKeyStore, JwtPluginOptions, JwtSigningAlgorithm, ManagedKeyStatus, ManagedSigningKey, PublicJsonWebKey, RemoteJwksVerifierOptions, VerifyJwtOptions, } from './types';
/**
 * Official stateless JWT access token & automatic JWKS rotation plugin for Sea Auth.
 */
export declare function jwtPlugin(options?: JwtPluginOptions): SeaAuthPlugin<'jwt', JwtPluginOptions, JwtExtension>;
//# sourceMappingURL=index.d.ts.map