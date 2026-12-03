import type { IncomingMessage, ServerResponse } from 'node:http';
import { createAuthHandler } from './handler';
import type { AnySeaAuthEngine, AuthHandlerOptions } from './context';

export interface NodeIncomingRequestLike extends IncomingMessage {
  /** Express / Fastify original full URL including mount path. */
  originalUrl?: string | undefined;
  /** Pre-parsed body attached by middleware such as `express.json()`. */
  body?: unknown;
  /** Direct socket / Express IP. */
  ip?: string | undefined;
}

function concatUint8Arrays(chunks: readonly Uint8Array[], totalLength: number): Uint8Array {
  const combined = new Uint8Array(totalLength);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return combined;
}

/**
 * Converts a Node.js `IncomingMessage` into a Web Standard `Request`.
 * Preserves pre-parsed body (if middleware already consumed the stream) without double-reading.
 */
export async function toWebRequest(
  req: NodeIncomingRequestLike,
  options?: { readonly trustProxy?: boolean; readonly maxBodyBytes?: number }
): Promise<{ readonly request: Request; readonly parsedBody?: unknown }> {
  const trustProxy = options?.trustProxy === true;
  const maxBodyBytes = options?.maxBodyBytes ?? 65_536;

  const headers = new Headers();
  for (const [key, value] of Object.entries(req.headers)) {
    if (value === undefined) continue;
    if (Array.isArray(value)) {
      for (const v of value) headers.append(key, v);
    } else {
      headers.set(key, value);
    }
  }

  const forwardedProto = trustProxy ? headers.get('x-forwarded-proto')?.split(',')[0]?.trim() : undefined;
  const proto = forwardedProto || ((req.socket as { encrypted?: boolean } | undefined)?.encrypted ? 'https' : 'http');
  const host = (trustProxy ? headers.get('x-forwarded-host') : undefined) || headers.get('host') || 'localhost';
  const rawPath = req.originalUrl || req.url || '/';
  const url = `${proto}://${host}${rawPath.startsWith('/') ? rawPath : `/${rawPath}`}`;
  const method = (req.method || 'GET').toUpperCase();

  // If middleware (e.g. express.json()) already parsed req.body, pass it separately
  if (req.body !== undefined && method !== 'GET' && method !== 'HEAD') {
    const request = new Request(url, { method, headers });
    return { request, parsedBody: req.body };
  }

  if (method === 'GET' || method === 'HEAD') {
    return { request: new Request(url, { method, headers }) };
  }

  // Read raw Node stream safely with strict byte cap without Node Buffer dependency
  const chunks: Uint8Array[] = [];
  const textEncoder = new TextEncoder();
  let totalBytes = 0;
  let storedBytes = 0;

  await new Promise<void>((resolve, reject) => {
    req.on('data', (chunk: Uint8Array | string) => {
      const bytes = typeof chunk === 'string' ? textEncoder.encode(chunk) : chunk;
      totalBytes += bytes.byteLength;
      if (totalBytes <= maxBodyBytes + 1) {
        chunks.push(bytes);
        storedBytes += bytes.byteLength;
      }
    });
    req.on('end', () => resolve());
    req.on('error', (err) => reject(err));
  });

  const rawBody = concatUint8Arrays(chunks, storedBytes);
  return {
    request: new Request(url, {
      method,
      headers,
      body: rawBody.byteLength > 0 ? new Uint8Array(rawBody) : null,
    }),
  };
}

/**
 * Writes a Web Standard `Response` (including multiple `Set-Cookie` headers) to a Node.js `ServerResponse`.
 */
export async function writeWebResponse(response: Response, res: ServerResponse): Promise<void> {
  res.statusCode = response.status;

  const setCookies =
    typeof (response.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie ===
    'function'
      ? (response.headers as Headers & { getSetCookie: () => string[] }).getSetCookie()
      : [];

  response.headers.forEach((value, key) => {
    if (key.toLowerCase() === 'set-cookie') return;
    res.setHeader(key, value);
  });

  if (setCookies.length > 0) {
    res.setHeader('set-cookie', setCookies);
  } else {
    const single = response.headers.get('set-cookie');
    if (single) {
      res.setHeader('set-cookie', single);
    }
  }

  if (!response.body) {
    res.end();
    return;
  }

  const payload = new Uint8Array(await response.arrayBuffer());
  res.end(payload);
}

/**
 * Creates a Node.js `(req, res) => Promise<void>` handler backed by Sea Auth's Web Standard handler.
 */
export function createNodeAuthHandler(
  auth: AnySeaAuthEngine,
  options: AuthHandlerOptions = {}
): (req: NodeIncomingRequestLike, res: ServerResponse) => Promise<void> {
  const fetchHandler = createAuthHandler(auth, options);

  return async function nodeAuthHandler(req, res) {
    const { request, parsedBody } = await toWebRequest(req, {
      ...(options.trustProxy !== undefined ? { trustProxy: options.trustProxy } : {}),
      ...(options.maxBodyBytes !== undefined ? { maxBodyBytes: options.maxBodyBytes } : {}),
    });
    const fallbackIp = req.ip ?? req.socket?.remoteAddress;
    const response = await fetchHandler(request, {
      ...(fallbackIp !== undefined ? { ipAddress: fallbackIp } : {}),
      ...(parsedBody !== undefined ? { parsedBody } : {}),
    });
    await writeWebResponse(response, res);
  };
}
