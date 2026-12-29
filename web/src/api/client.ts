// SPDX-License-Identifier: AGPL-3.0-only

export class ApiError extends Error {
  readonly status: number;
  readonly body: unknown;

  constructor(status: number, message: string, body?: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.body = body;
  }
}

/**
 * The path the Web UI is served under, with a trailing slash: "/" at the root, "/virca/" behind a
 * reverse proxy at https://host/virca/. Everything the server defines as a root path ("/api/...",
 * "/legal/...", "/mcp", "/#invite/...") lives under it.
 */
export function appBasePath(): string {
  if (typeof document === "undefined") return "/";
  return new URL(".", document.baseURI).pathname;
}

/** A server root path under the mount point: "/api/x" → "/virca/api/x" when mounted at /virca/. */
export function appPath(path: string): string {
  return appBasePath() + path.replace(/^\/+/, "");
}

/** Origin plus mount point without the trailing slash, for copyable URLs: "https://host/virca". */
export function appOriginPath(): string {
  if (typeof document === "undefined") return "";
  const base = new URL(".", document.baseURI);
  return base.origin + base.pathname.replace(/\/$/, "");
}

/** The absolute URL of a server root path, for text people copy (MCP endpoint, webhooks, invites). */
export function appUrl(path: string): string {
  return `${appOriginPath()}/${path.replace(/^\/+/, "")}`;
}

let csrfToken = "";
let unauthorizedHandler: (() => void) | null = null;

export function setCsrfToken(token: string): void {
  csrfToken = token;
}

export function getCsrfToken(): string {
  return csrfToken;
}

export function setUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

export interface RequestOptions {
  body?: unknown;
  signal?: AbortSignal;
  suppressUnauthorized?: boolean;
  headers?: Record<string, string>;
}

async function parseErrorBody(res: Response): Promise<{ message: string; body: unknown }> {
  const ct = res.headers.get("content-type") || "";
  if (ct.includes("application/json")) {
    try {
      const body = (await res.json()) as Record<string, unknown>;
      const msg =
        (typeof body.error === "string" && body.error) ||
        (typeof body.message === "string" && body.message) ||
        `HTTP ${res.status}`;
      return { message: msg, body };
    } catch {
      return { message: `HTTP ${res.status}`, body: null };
    }
  }
  const text = await res.text().catch(() => "");
  return { message: text.trim() || `HTTP ${res.status}`, body: text };
}

async function send(
  method: "GET" | "POST" | "PUT" | "DELETE" | "PATCH",
  path: string,
  options: RequestOptions,
): Promise<Response> {
  const headers: Record<string, string> = {
    ...(options.headers || {}),
  };
  const isMutation = method !== "GET";
  if (isMutation && csrfToken) {
    headers["x-csrf-token"] = csrfToken;
  }
  let body: BodyInit | undefined;
  if (options.body !== undefined) {
    headers["content-type"] = "application/json";
    body = JSON.stringify(options.body);
  }

  const res = await fetch(appPath(path), {
    method,
    credentials: "same-origin",
    headers,
    body,
    signal: options.signal,
  });

  if (res.status === 401 && !options.suppressUnauthorized && unauthorizedHandler) {
    unauthorizedHandler();
  }

  if (!res.ok) {
    const parsed = await parseErrorBody(res);
    throw new ApiError(res.status, parsed.message, parsed.body);
  }
  return res;
}

/**
 * A JSON endpoint: the body must be JSON, so an HTML page from a proxy or a stale route (even
 * with HTTP 200) fails here instead of deep inside a page. An empty body (204, bare 201) is
 * `undefined`.
 */
export async function apiRequest<T = unknown>(
  method: "GET" | "POST" | "PUT" | "DELETE" | "PATCH",
  path: string,
  options: RequestOptions = {},
): Promise<T> {
  const res = await send(method, path, options);
  const text = res.status === 204 ? "" : await res.text();
  if (!text) {
    return undefined as T;
  }
  const mediaType = (res.headers.get("content-type") || "").split(";")[0].trim();
  if (!/^application\/(.+\+)?json$/i.test(mediaType)) {
    throw new ApiError(res.status, `Expected JSON from ${path} but got ${mediaType || "no content type"}`, text);
  }
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new ApiError(res.status, `Malformed JSON from ${path}`, text);
  }
}

export const api = {
  get: <T = unknown>(path: string, opts?: Omit<RequestOptions, "body">) => apiRequest<T>("GET", path, opts),
  /** A plain-text resource such as `/legal/LICENSE`. */
  getText: async (path: string, opts?: Omit<RequestOptions, "body">) => (await send("GET", path, opts ?? {})).text(),
  post: <T = unknown>(path: string, body?: unknown, opts?: Omit<RequestOptions, "body">) =>
    apiRequest<T>("POST", path, { ...opts, body }),
  put: <T = unknown>(path: string, body?: unknown, opts?: Omit<RequestOptions, "body">) =>
    apiRequest<T>("PUT", path, { ...opts, body }),
  patch: <T = unknown>(path: string, body?: unknown, opts?: Omit<RequestOptions, "body">) =>
    apiRequest<T>("PATCH", path, { ...opts, body }),
  del: <T = unknown>(path: string, body?: unknown, opts?: Omit<RequestOptions, "body">) =>
    apiRequest<T>("DELETE", path, { ...opts, body }),
};
