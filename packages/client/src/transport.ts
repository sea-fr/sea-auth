import { SeaAuthClientError, parseServerErrorPayload } from './errors';
import type {
  AuthClientResult,
  ClientFetchTransport,
  ClientHttpMethod,
  ClientRequestContext,
  HeadersFactory,
  HeadersInput,
  RequestOptions,
  SeaAuthClientOptions,
} from './types';

const DEFAULT_BASE_PATH = '/api/auth';
const DEFAULT_TIMEOUT_MS = 15_000;
const ALLOWED_BASE_PROTOCOLS = new Set<string>(['http:', 'https:']);

/**
 * Validates and normalizes `baseURL` to block dangerous schemes such as `javascript:` or `data:`.
 */
export function normalizeBaseUrl(baseURL?: string): string {
  if (baseURL === undefined || baseURL.trim() === '') {
    return '';
  }
  const trimmed = baseURL.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new SeaAuthClientError({
      code: 'CLIENT_INVALID_BASE_URL',
      message: `Invalid baseURL "${baseURL}". Expected an http:// or https:// URL.`,
      status: 0,
      retryable: false,
    });
  }
  if (!ALLOWED_BASE_PROTOCOLS.has(parsed.protocol)) {
    throw new SeaAuthClientError({
      code: 'CLIENT_INVALID_BASE_URL',
      message: `Unsupported baseURL protocol "${parsed.protocol}". Only http: and https: are allowed.`,
      status: 0,
      retryable: false,
    });
  }
  const normalizedPath = parsed.pathname.replace(/\/+$/, '');
  return `${parsed.origin}${normalizedPath}`;
}

/**
 * Normalizes `basePath` so it always starts with `/` and has no trailing slash (except root `/`).
 */
export function normalizeBasePath(basePath?: string): string {
  const raw = (basePath ?? DEFAULT_BASE_PATH).trim();
  if (raw === '' || raw === '/') {
    return '';
  }
  if (raw.includes('..') || raw.includes('://')) {
    throw new SeaAuthClientError({
      code: 'CLIENT_INVALID_BASE_PATH',
      message: `Invalid basePath "${raw}". Must be a clean relative path without traversal segments.`,
      status: 0,
      retryable: false,
    });
  }
  const withLeading = raw.startsWith('/') ? raw : `/${raw}`;
  return withLeading.replace(/\/+$/, '');
}

function appendHeaders(target: Headers, input?: HeadersInput): void {
  if (!input) return;
  if (input instanceof Headers) {
    input.forEach((value, key) => target.set(key, value));
    return;
  }
  if (Array.isArray(input)) {
    for (const pair of input) {
      if (Array.isArray(pair) && pair.length >= 2) {
        target.set(String(pair[0]), String(pair[1]));
      }
    }
    return;
  }
  for (const [key, value] of Object.entries(input)) {
    if (typeof value === 'string') {
      target.set(key, value);
    }
  }
}

async function resolveDefaultHeaders(
  headers?: HeadersInput | HeadersFactory
): Promise<HeadersInput | undefined> {
  if (typeof headers === 'function') {
    return await headers();
  }
  return headers;
}

function createAbortSignal(
  timeoutMs: number,
  externalSignal?: AbortSignal
): { signal: AbortSignal; cleanup: () => void; didTimeout: () => boolean } {
  const controller = new AbortController();
  let timedOut = false;
  let timer: ReturnType<typeof setTimeout> | undefined;

  const onExternalAbort = (): void => {
    controller.abort(externalSignal?.reason);
  };

  if (externalSignal) {
    if (externalSignal.aborted) {
      controller.abort(externalSignal.reason);
    } else {
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }
  }

  if (timeoutMs > 0 && Number.isFinite(timeoutMs)) {
    timer = setTimeout(() => {
      timedOut = true;
      controller.abort(new Error(`Request timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    if (typeof timer === 'object' && timer !== null && 'unref' in timer) {
      (timer as { unref?: () => void }).unref?.();
    }
  }

  return {
    signal: controller.signal,
    didTimeout: () => timedOut,
    cleanup: () => {
      if (timer !== undefined) clearTimeout(timer);
      if (externalSignal) {
        externalSignal.removeEventListener('abort', onExternalAbort);
      }
    },
  };
}

export function createFetchTransport(options: SeaAuthClientOptions = {}): ClientFetchTransport {
  const baseURL = normalizeBaseUrl(options.baseURL);
  const basePath = normalizeBasePath(options.basePath);
  const defaultCredentials: RequestCredentials = options.credentials ?? 'include';
  const defaultTimeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const defaultThrowOnError = options.throwOnError === true;
  const fetchImpl = options.fetch ?? globalThis.fetch;

  // Explicitly held in JS memory only — NEVER written to localStorage or sessionStorage.
  let memoryBearerToken: string | null = null;

  function buildUrl(
    relativePath: string,
    query?: Readonly<Record<string, string | number | boolean | undefined>>
  ): string {
    const cleanRelative = relativePath.startsWith('/') ? relativePath : `/${relativePath}`;
    let fullUrl = `${baseURL}${basePath}${cleanRelative}`;
    if (query) {
      const params = new URLSearchParams();
      for (const [key, value] of Object.entries(query)) {
        if (value !== undefined) {
          params.set(key, String(value));
        }
      }
      const qs = params.toString();
      if (qs.length > 0) {
        fullUrl += (fullUrl.includes('?') ? '&' : '?') + qs;
      }
    }
    return fullUrl;
  }

  async function request<T>(
    method: ClientHttpMethod,
    relativePath: string,
    body?: unknown,
    callOptions: RequestOptions = {}
  ): Promise<AuthClientResult<T>> {
    const shouldThrow = callOptions.throwOnError ?? defaultThrowOnError;
    const url = buildUrl(relativePath, callOptions.query);
    const credentials = callOptions.credentials ?? defaultCredentials;
    const timeoutMs = callOptions.timeoutMs ?? defaultTimeoutMs;

    if (typeof fetchImpl !== 'function') {
      const error = new SeaAuthClientError({
        code: 'CLIENT_FETCH_UNAVAILABLE',
        message: 'No Fetch API implementation is available in this runtime. Pass `options.fetch`.',
        status: 0,
        retryable: false,
      });
      if (shouldThrow) throw error;
      return { data: null, error, response: null };
    }

    const headers = new Headers();
    headers.set('accept', 'application/json');
    headers.set('x-requested-with', 'SeaAuthClient');

    const resolvedDefaults = await resolveDefaultHeaders(options.headers);
    appendHeaders(headers, resolvedDefaults);
    appendHeaders(headers, callOptions.headers);

    if (memoryBearerToken && !headers.has('authorization')) {
      headers.set('authorization', `Bearer ${memoryBearerToken}`);
    }

    let serializedBody: string | undefined;
    if (body !== undefined && method !== 'GET') {
      if (!headers.has('content-type')) {
        headers.set('content-type', 'application/json');
      }
      serializedBody = JSON.stringify(body);
    }

    const ctx: ClientRequestContext = {
      url,
      method,
      headers,
      credentials,
    };

    if (options.onRequest) {
      await options.onRequest(ctx);
    }

    const abortState = createAbortSignal(timeoutMs, callOptions.signal);
    try {
      const init: RequestInit = {
        method,
        headers,
        credentials,
        signal: abortState.signal,
        ...(serializedBody !== undefined ? { body: serializedBody } : {}),
      };

      const response = await fetchImpl(url, init);
      if (options.onResponse) {
        await options.onResponse(response, ctx);
      }

      const text = await response.text();
      let payload: unknown = null;
      if (text.trim().length > 0) {
        try {
          payload = JSON.parse(text);
        } catch (parseErr) {
          if (response.ok) {
            const error = new SeaAuthClientError({
              code: 'CLIENT_INVALID_RESPONSE',
              message: 'Server returned non-JSON response for an authentication endpoint.',
              status: response.status,
              retryable: false,
              cause: parseErr,
            });
            if (options.onError) await options.onError(error, ctx);
            if (shouldThrow) throw error;
            return { data: null, error, response };
          }
          payload = { message: text.slice(0, 200) };
        }
      }

      if (!response.ok) {
        const error = parseServerErrorPayload(response.status, payload);
        if (options.onError) await options.onError(error, ctx);
        if (shouldThrow) throw error;
        return { data: null, error, response };
      }

      return {
        data: payload as T,
        error: null,
        response,
      };
    } catch (err) {
      if (err instanceof SeaAuthClientError) {
        if (shouldThrow) throw err;
        return { data: null, error: err, response: null };
      }

      const error = abortState.didTimeout()
        ? new SeaAuthClientError({
            code: 'CLIENT_REQUEST_TIMEOUT',
            message: `Authentication request timed out after ${timeoutMs}ms.`,
            status: 0,
            retryable: true,
            cause: err,
          })
        : new SeaAuthClientError({
            code: 'CLIENT_NETWORK_ERROR',
            message: err instanceof Error ? err.message : 'Network error during authentication request.',
            status: 0,
            retryable: true,
            cause: err,
          });

      if (options.onError) await options.onError(error, ctx);
      if (shouldThrow) throw error;
      return { data: null, error, response: null };
    } finally {
      abortState.cleanup();
    }
  }

  return {
    request,
    buildUrl,
    setBearerToken(token: string | null) {
      memoryBearerToken = token && token.trim().length > 0 ? token.trim() : null;
    },
    getBearerToken() {
      return memoryBearerToken;
    },
  };
}
