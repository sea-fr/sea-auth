import { type SeaAuthPlugin } from 'sea-auth';
import type { AdminExtension, AdminPluginOptions } from './types';
declare module 'sea-auth' {
    interface SeaAuthCustomEvents {
        'admin:user_banned': {
            readonly actorId: string;
            readonly targetUserId: string;
            readonly reason: string;
            readonly revokedSessions: number;
            readonly ipAddress?: string;
            readonly timestamp: number;
        };
        'admin:user_unbanned': {
            readonly actorId: string;
            readonly targetUserId: string;
            readonly ipAddress?: string;
            readonly timestamp: number;
        };
        'admin:user_role_updated': {
            readonly actorId: string;
            readonly targetUserId: string;
            readonly previousRole: string;
            readonly newRole: string;
            readonly ipAddress?: string;
            readonly timestamp: number;
        };
        'admin:user_deleted': {
            readonly actorId: string;
            readonly targetUserId: string;
            readonly ipAddress?: string;
            readonly timestamp: number;
        };
        'admin:sessions_revoked': {
            readonly actorId: string;
            readonly targetUserId: string;
            readonly revokedCount: number;
            readonly ipAddress?: string;
            readonly timestamp: number;
        };
        'admin:impersonation_started': {
            readonly actorId: string;
            readonly targetUserId: string;
            readonly sessionId: string;
            readonly reason: string;
            readonly expiresAt: string;
            readonly ipAddress?: string;
            readonly timestamp: number;
        };
        'admin:impersonation_stopped': {
            readonly actorId: string;
            readonly targetUserId: string;
            readonly sessionId: string;
            readonly ipAddress?: string;
            readonly timestamp: number;
        };
    }
}
export type { AdminExtension, AdminPluginOptions, AdminUserBanInfo, AdminUserSummary, BanUserInput, DeleteTargetUserInput, ImpersonationAuditClaims, RevokeTargetSessionsInput, SetUserRoleInput, StartImpersonationInput, StartImpersonationResult, StopImpersonationInput, StopImpersonationResult, UnbanUserInput, } from './types';
/**
 * Enterprise Admin User Management & Audited Time-Bounded Impersonation plugin.
 */
export declare function adminPlugin(options?: AdminPluginOptions): SeaAuthPlugin<'admin', AdminPluginOptions, AdminExtension>;
//# sourceMappingURL=index.d.ts.map