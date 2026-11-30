import type { ServerResponse } from 'node:http';
import { type AnySeaAuthEngine, type AuthHandlerOptions, type NodeIncomingRequestLike, type SeaAuthLocalsContext } from '@sea-auth/http';
export interface ExpressRequestLike extends NodeIncomingRequestLike {
    seaAuth?: SeaAuthLocalsContext | undefined;
}
export interface ExpressResponseLike extends ServerResponse {
    status?: ((code: number) => unknown) | undefined;
    json?: ((body?: unknown) => unknown) | undefined;
    redirect?: ((status: number, url: string) => unknown) | undefined;
    append?: ((field: string, value?: string | string[]) => unknown) | undefined;
}
export type ExpressNextFunction = (err?: unknown) => void;
export type ExpressHandler = (req: ExpressRequestLike, res: ExpressResponseLike, next: ExpressNextFunction) => void | Promise<void>;
/**
 * Express middleware resolving the verified Sea Auth session onto `req.seaAuth`
 * and forwarding sliding-session `Set-Cookie` refresh headers cleanly.
 */
export declare function createExpressAuthMiddleware(auth: AnySeaAuthEngine, options?: {
    readonly trustProxy?: boolean;
}): ExpressHandler;
/**
 * Express route handler mounting all Sea Auth REST & plugin endpoints under `auth.config.basePath`.
 * Works seamlessly whether `express.json()` is mounted before or after.
 */
export declare function createExpressAuthHandler(auth: AnySeaAuthEngine, options?: AuthHandlerOptions): ExpressHandler;
export interface RequireExpressAuthOptions {
    /** Optional relative path or trusted origin for browser redirect instead of 401 JSON. */
    readonly redirectTo?: string;
}
/**
 * Express route guard requiring an authenticated `req.seaAuth.session` populated by `createExpressAuthMiddleware`.
 */
export declare function requireExpressAuth(options?: RequireExpressAuthOptions): ExpressHandler;
//# sourceMappingURL=index.d.ts.map