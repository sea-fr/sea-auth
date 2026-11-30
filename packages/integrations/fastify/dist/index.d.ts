import { type AnySeaAuthEngine, type AuthHandlerOptions, type SeaAuthLocalsContext } from '@sea-auth/http';
import { type HeadersInput } from 'sea-auth';
export interface FastifyRequestLike {
    readonly method?: string;
    readonly url?: string;
    readonly headers: HeadersInput;
    readonly ip?: string;
    readonly protocol?: string;
    readonly hostname?: string;
    readonly body?: unknown;
    seaAuth?: SeaAuthLocalsContext | null;
}
export interface FastifyReplyLike {
    code(statusCode: number): FastifyReplyLike;
    header(name: string, value: string | string[]): FastifyReplyLike;
    getHeader?(name: string): string | string[] | number | undefined;
    redirect(url: string, code?: number): unknown;
    send(payload?: unknown): unknown;
}
export type FastifyHookHandler = (request: FastifyRequestLike, reply: FastifyReplyLike) => Promise<void> | void;
export type FastifyRouteHandler = (request: FastifyRequestLike, reply: FastifyReplyLike) => Promise<unknown>;
export interface FastifyInstanceLike {
    decorateRequest(property: string, value: unknown): void;
    addHook(name: 'onRequest' | 'preHandler', hook: FastifyHookHandler): void;
    route(options: {
        method: readonly string[] | string[];
        url: string;
        handler: FastifyRouteHandler;
    }): void;
}
export interface FastifyAuthPluginOptions extends AuthHandlerOptions {
    /**
     * Automatically mount all Sea Auth REST & plugin routes under `auth.config.basePath`.
     * Default: `true`.
     */
    readonly mountRoutes?: boolean;
}
/**
 * Creates a Fastify plugin that decorates `request.seaAuth`, populates verified sessions
 * in `onRequest`, forwards sliding-session `Set-Cookie` headers, and mounts `/api/auth/*`.
 * Works seamlessly for both live HTTP traffic and `fastify.inject()`.
 */
export declare function createFastifyAuthPlugin(auth: AnySeaAuthEngine, options?: FastifyAuthPluginOptions): (fastify: FastifyInstanceLike) => Promise<void>;
export interface RequireFastifyAuthOptions {
    /** Optional relative path or trusted origin for browser redirect instead of 401 JSON. */
    readonly redirectTo?: string;
}
/**
 * Fastify `preHandler` guard requiring an authenticated `request.seaAuth.session`.
 */
export declare function requireFastifyAuth(options?: RequireFastifyAuthOptions): FastifyHookHandler;
//# sourceMappingURL=index.d.ts.map