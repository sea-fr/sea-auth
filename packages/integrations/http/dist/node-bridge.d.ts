import type { IncomingMessage, ServerResponse } from 'node:http';
import type { AnySeaAuthEngine, AuthHandlerOptions } from './context';
export interface NodeIncomingRequestLike extends IncomingMessage {
    /** Express / Fastify original full URL including mount path. */
    originalUrl?: string | undefined;
    /** Pre-parsed body attached by middleware such as `express.json()`. */
    body?: unknown;
    /** Direct socket / Express IP. */
    ip?: string | undefined;
}
/**
 * Converts a Node.js `IncomingMessage` into a Web Standard `Request`.
 * Preserves pre-parsed body (if middleware already consumed the stream) without double-reading.
 */
export declare function toWebRequest(req: NodeIncomingRequestLike, options?: {
    readonly trustProxy?: boolean;
    readonly maxBodyBytes?: number;
}): Promise<{
    readonly request: Request;
    readonly parsedBody?: unknown;
}>;
/**
 * Writes a Web Standard `Response` (including multiple `Set-Cookie` headers) to a Node.js `ServerResponse`.
 */
export declare function writeWebResponse(response: Response, res: ServerResponse): Promise<void>;
/**
 * Creates a Node.js `(req, res) => Promise<void>` handler backed by Sea Auth's Web Standard handler.
 */
export declare function createNodeAuthHandler(auth: AnySeaAuthEngine, options?: AuthHandlerOptions): (req: NodeIncomingRequestLike, res: ServerResponse) => Promise<void>;
//# sourceMappingURL=node-bridge.d.ts.map