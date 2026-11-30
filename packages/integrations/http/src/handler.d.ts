import { type AnySeaAuthEngine, type AuthHandlerOptions, type RequestAuthContext } from './context';
/**
 * Creates a Web Standard `(request: Request, ctx?) => Promise<Response>` handler for all
 * Sea Auth Core authentication routes and registered plugin routes.
 */
export declare function createAuthHandler(auth: AnySeaAuthEngine, options?: AuthHandlerOptions): (request: Request, context?: RequestAuthContext) => Promise<Response>;
//# sourceMappingURL=handler.d.ts.map