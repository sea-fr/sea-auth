import type { ServerResponse } from 'node:http';
import { type AnySeaAuthEngine, type AuthHandlerOptions, type NodeIncomingRequestLike, type SeaAuthLocalsContext } from '@sea-auth/http';
import { type PublicSession, type PublicUser } from 'sea-auth';
export interface NuxtEventContext extends Record<string, unknown> {
    seaAuth?: SeaAuthLocalsContext;
    session?: PublicSession | null;
    user?: PublicUser | null;
}
export interface H3EventLike {
    readonly context: NuxtEventContext;
    readonly node?: {
        readonly req: NodeIncomingRequestLike;
        readonly res: ServerResponse;
    };
    readonly web?: {
        readonly request: Request;
    };
}
export declare class NuxtAuthHttpError extends Error {
    readonly statusCode: number;
    readonly statusMessage: string;
    readonly data: {
        readonly code: string;
        readonly message: string;
    };
    constructor(statusCode: number, code: string, message: string);
}
export declare class NuxtAuthRedirectError extends Error {
    readonly statusCode = 302;
    readonly location: string;
    constructor(location: string);
}
/**
 * Creates a Nitro/h3 event handler for Nuxt (`server/api/auth/[...].ts`).
 * Supports both Web Standard `event.web.request` (Cloudflare/Edge/Deno) and Node `event.node.req`/`res`.
 */
export declare function createNuxtAuthHandler(auth: AnySeaAuthEngine, options?: AuthHandlerOptions): (event: H3EventLike) => Promise<Response | undefined>;
/**
 * Creates a Nuxt server middleware (`server/middleware/auth.ts`) that resolves verified
 * Sea Auth session state onto `event.context.seaAuth`, `event.context.session`, and `event.context.user`.
 */
export declare function createNuxtAuthMiddleware(auth: AnySeaAuthEngine, options?: {
    readonly trustProxy?: boolean;
}): (event: H3EventLike) => Promise<void>;
/**
 * Reads the resolved Sea Auth session from a Nuxt/h3 event context.
 */
export declare function getNuxtSession(event: H3EventLike): {
    readonly session: PublicSession | null;
    readonly user: PublicUser | null;
};
export interface RequireNuxtSessionOptions {
    /** Optional relative path or trusted origin for browser redirect when unauthenticated. */
    readonly redirectTo?: string;
}
/**
 * Enforces an authenticated Sea Auth session in a Nuxt server route (`server/api/*`).
 */
export declare function requireNuxtSession(event: H3EventLike, options?: RequireNuxtSessionOptions): {
    readonly session: PublicSession;
    readonly user: PublicUser;
};
//# sourceMappingURL=index.d.ts.map