import type { ResolvedSeaAuthConfig } from '../config/config';
import { type CoreDatabaseAdapter } from '../database/adapter';
import type { SeaAuthEventBus } from '../events/event-bus';
import { type HeadersInput } from '../security/cookies';
import type { DeepReadonly, PublicSession, PublicUser } from '../types/common';
export interface CreateSessionOptions {
    readonly userId: string;
    readonly ipAddress?: string | undefined;
    readonly userAgent?: string | undefined;
    readonly headers?: HeadersInput | undefined;
    readonly metadata?: Readonly<Record<string, unknown>> | undefined;
}
export interface CreatedSessionResult {
    readonly session: PublicSession;
    readonly token: string;
    readonly setCookie: string;
}
export interface ValidatedSessionResult {
    readonly session: PublicSession;
    readonly user: PublicUser;
    readonly refreshed: boolean;
    readonly setCookie?: string;
}
export interface SessionLookupInput {
    readonly headers?: HeadersInput | undefined;
    readonly sessionToken?: string | undefined;
    readonly ipAddress?: string | undefined;
    readonly userAgent?: string | undefined;
}
export interface RefreshSessionInput extends SessionLookupInput {
    /** Rotate the opaque session token (mitigates fixation & long-lived token theft). Default: false. */
    readonly rotateToken?: boolean | undefined;
}
export interface RefreshedSessionResult {
    readonly session: PublicSession;
    readonly user: PublicUser;
    readonly rotated: boolean;
    readonly token?: string;
    readonly setCookie: string;
}
export interface SessionManagerDeps {
    readonly config: DeepReadonly<ResolvedSeaAuthConfig>;
    readonly getAdapter: () => CoreDatabaseAdapter;
    readonly events: SeaAuthEventBus;
}
/**
 * Server-side session manager enforcing CSPRNG 256-bit tokens, SHA-256 verifier hashing,
 * sliding + absolute expiration, concurrent session caps, rotation, and ownership-checked revocation.
 */
export declare class SessionManager {
    private readonly config;
    private readonly getAdapter;
    private readonly events;
    constructor(deps: SessionManagerDeps);
    resolveToken(input: SessionLookupInput): string | undefined;
    computeStoredVerifier(rawToken: string): string;
    extractClientMeta(input: {
        readonly headers?: HeadersInput | undefined;
        readonly ipAddress?: string | undefined;
        readonly userAgent?: string | undefined;
    }): {
        readonly ipAddress: string | null;
        readonly userAgent: string | null;
    };
    /**
     * Creates a new server-side session with a fresh 256-bit CSPRNG token and enforces concurrent caps.
     */
    createSession(options: CreateSessionOptions): Promise<CreatedSessionResult>;
    /**
     * Validates a session token, checks revocation/sliding/absolute expiration,
     * emits suspicious context drift events if detected, and performs sliding refresh when due.
     */
    validateSession(input: SessionLookupInput): Promise<ValidatedSessionResult | null>;
    /**
     * Explicitly refreshes a session and optionally rotates its cryptographic verifier token.
     */
    refreshSession(input: RefreshSessionInput): Promise<RefreshedSessionResult>;
    /**
     * Revokes the current session identified by cookie/token and returns a clear-cookie header.
     */
    revokeByToken(input: SessionLookupInput, reason?: string): Promise<{
        readonly revoked: boolean;
        readonly clearCookie: string;
    }>;
    /**
     * Revokes a specific session by ID, enforcing ownership so users can only revoke their own devices.
     */
    revokeSessionById(sessionId: string, ownerUserId: string, reason?: string): Promise<boolean>;
    /**
     * Revokes all active sessions for a user (optionally preserving the current session).
     */
    revokeAllUserSessions(userId: string, reason?: string, exceptSessionId?: string): Promise<number>;
    /**
     * Lists active non-expired sessions for a user with device metadata (stripped of tokenHash).
     */
    listUserSessions(userId: string, currentSessionId?: string): Promise<readonly PublicSession[]>;
}
//# sourceMappingURL=session-manager.d.ts.map