import type { MaybePromise, PublicSession, PublicUser } from 'sea-auth';
export interface AdminUserBanInfo {
    readonly banned: boolean;
    readonly reason?: string;
    readonly bannedBy?: string;
    readonly bannedAt?: string;
    readonly banExpiresAt?: string | null;
}
export interface AdminUserSummary {
    readonly user: PublicUser;
    readonly role: string;
    readonly ban: AdminUserBanInfo;
}
export interface BanUserInput {
    readonly actorId: string;
    readonly actorSessionId?: string;
    readonly targetUserId: string;
    readonly reason: string;
    readonly expiresInSeconds?: number;
    readonly ipAddress?: string;
}
export interface UnbanUserInput {
    readonly actorId: string;
    readonly actorSessionId?: string;
    readonly targetUserId: string;
    readonly ipAddress?: string;
}
export interface SetUserRoleInput {
    readonly actorId: string;
    readonly actorSessionId?: string;
    readonly targetUserId: string;
    readonly role: string;
    readonly ipAddress?: string;
}
export interface RevokeTargetSessionsInput {
    readonly actorId: string;
    readonly actorSessionId?: string;
    readonly targetUserId: string;
    readonly ipAddress?: string;
}
export interface DeleteTargetUserInput {
    readonly actorId: string;
    readonly actorSessionId?: string;
    readonly targetUserId: string;
    readonly ipAddress?: string;
}
export interface StartImpersonationInput {
    readonly actorId: string;
    readonly actorSessionId?: string;
    readonly targetUserId: string;
    readonly reason: string;
    readonly durationSeconds?: number;
    readonly ipAddress?: string;
    readonly userAgent?: string;
}
export interface ImpersonationAuditClaims {
    readonly isImpersonating: true;
    readonly impersonatedBy: string;
    readonly impersonatorEmail: string;
    readonly impersonationReason: string;
    readonly impersonationStartedAt: string;
    readonly impersonationExpiresAt: string;
    readonly impersonatorSessionId?: string;
}
export interface StartImpersonationResult {
    readonly targetUser: PublicUser;
    readonly session: PublicSession;
    readonly token: string;
    readonly setCookie: string;
    readonly claims: ImpersonationAuditClaims;
}
export interface StopImpersonationInput {
    readonly sessionToken?: string;
    readonly sessionId?: string;
    readonly ipAddress?: string;
}
export interface StopImpersonationResult {
    readonly stopped: boolean;
    readonly clearCookie: string;
    readonly impersonatedBy?: string;
    readonly targetUserId?: string;
    readonly impersonatorSessionId?: string;
}
export interface AdminPluginOptions {
    /** Role hierarchy ranks (higher number = higher authority). */
    readonly roleRanks?: Readonly<Record<string, number>>;
    /** Role names allowed to access admin routes & impersonate lower-ranked users. Default: `['admin', 'owner', 'superadmin']`. */
    readonly adminRoles?: readonly string[];
    /** Explicit allowlist of admin user IDs (assigned `'superadmin'` or `'admin'` rank). */
    readonly adminUserIds?: readonly string[];
    /** Default time-bounded impersonation TTL in seconds. Default: `900` (15 minutes). */
    readonly defaultImpersonationSeconds?: number;
    /** Maximum allowed impersonation TTL in seconds. Default: `3600` (60 minutes). */
    readonly maxImpersonationSeconds?: number;
    /** Custom server-side admin role resolver hook. */
    readonly resolveUserRole?: (userId: string) => MaybePromise<string>;
    /** Mount HTTP `/admin/*` endpoints. Default: `true`. */
    readonly enableRoutes?: boolean;
}
export type AdminExtension = {
    getUserRole(userId: string): Promise<string>;
    getUserBanStatus(userId: string): Promise<AdminUserBanInfo>;
    banUser(input: BanUserInput): Promise<AdminUserSummary>;
    unbanUser(input: UnbanUserInput): Promise<AdminUserSummary>;
    setUserRole(input: SetUserRoleInput): Promise<AdminUserSummary>;
    revokeUserSessions(input: RevokeTargetSessionsInput): Promise<number>;
    deleteUser(input: DeleteTargetUserInput): Promise<boolean>;
    startImpersonation(input: StartImpersonationInput): Promise<StartImpersonationResult>;
    stopImpersonation(input: StopImpersonationInput): Promise<StopImpersonationResult>;
    inspectImpersonation(sessionToken: string): Promise<ImpersonationAuditClaims | null>;
};
//# sourceMappingURL=types.d.ts.map