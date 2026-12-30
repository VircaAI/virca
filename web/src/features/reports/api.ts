// SPDX-License-Identifier: AGPL-3.0-only

import { api, appPath } from "../../api/client";

export type PageParamType = "string" | "number" | "bool" | "duration" | "host" | "enum" | (string & {});

export interface PageParam {
  name: string;
  type: PageParamType;
  default?: string | number | boolean | null;
  required?: boolean;
  min?: number | null;
  max?: number | null;
  label?: string | null;
  options?: string[] | null;
}

export interface PageRecord {
  name: string;
  version: number;
  title: string;
  description?: string;
  params: PageParam[];
  valid: boolean;
  last_error?: string | null;
  official?: boolean;
  updated_ms?: number;
  updated_by?: string;
  tags?: string[];
  content?: string;
}

export interface PageError {
  line: number;
  col: number;
  message: string;
}

export interface PageValidateResponse {
  ok: boolean;
  errors: PageError[];
  warnings?: PageError[];
  params?: PageParam[];
}

export type PageRunStatus = "running" | "completed" | "failed" | "canceled" | "timeout";

export interface PageRunRecord {
  pg_exid: string;
  name: string;
  version: number;
  title?: string;
  status: PageRunStatus | (string & {});
  requester?: string;
  via?: string;
  created_ms: number;
  ended_ms?: number | null;
  bytes?: number | null;
  error?: string | null;
  /** 1-based position of the error in the template; 0 or missing means no position. */
  error_line?: number | null;
  error_col?: number | null;
}

export interface PageRunSource {
  source: string;
  opts?: unknown;
  rows?: number;
  truncated?: boolean;
  filtered?: boolean;
  ms?: number;
  error?: string | null;
}

export interface PageRunDetail extends PageRunRecord {
  doc: string;
  /** Set when the result is held back: the permission it needs (a result showing incidents needs incident.view). */
  doc_hidden?: string;
  sources?: PageRunSource[];
  params?: Record<string, unknown>;
  log?: string[];
  sha256?: string;
}

const enc = encodeURIComponent;

export const pagesApi = {
  list: () => api.get<PageRecord[]>("/api/pages"),
  get: (name: string) => api.get<PageRecord>(`/api/pages/${enc(name)}`),
  save: (name: string, content: string) =>
    api.put<{ name: string; version: number; warnings?: PageError[] }>(`/api/pages/${enc(name)}`, { content }),
  remove: (name: string) => api.del(`/api/pages/${enc(name)}`),
  validate: (content: string) => api.post<PageValidateResponse>("/api/pages/validate", { content }),
  run: (name: string, params: Record<string, unknown>) =>
    api.post<{ pg_exid: string }>(`/api/pages/${enc(name)}/run`, { params }),
  runs: (filter: { name?: string; status?: string; limit?: number } = {}) => {
    const qs = new URLSearchParams();
    if (filter.name) qs.set("name", filter.name);
    if (filter.status) qs.set("status", filter.status);
    qs.set("limit", String(filter.limit ?? 100));
    return api.get<PageRunRecord[]>(`/api/page-runs?${qs.toString()}`);
  },
  runDetail: (id: string) => api.get<PageRunDetail>(`/api/page-runs/${enc(id)}`),
  cancel: (id: string) => api.post(`/api/page-runs/${enc(id)}/cancel`),
  docUrl: (id: string) => appPath(`/api/page-runs/${enc(id)}/doc`),
};

export const pageKeys = {
  pages: ["pages"] as const,
  page: (name: string) => ["pages", name] as const,
  runs: (filter: object) => ["page-runs", filter] as const,
  run: (id: string) => ["page-run", id] as const,
};

/** Read `{errors:[{line,col,message}]}` from an API error body (PUT 400 on an invalid template). */
export function pageErrorsFrom(body: unknown): PageError[] {
  if (typeof body !== "object" || body === null) return [];
  const errors = (body as { errors?: unknown }).errors;
  if (!Array.isArray(errors)) return [];
  return errors
    .filter((e): e is Record<string, unknown> => typeof e === "object" && e !== null)
    .map((e) => ({
      line: typeof e.line === "number" ? e.line : 0,
      col: typeof e.col === "number" ? e.col : 0,
      message: typeof e.message === "string" ? e.message : String(e.message ?? ""),
    }));
}

/**
 * Split a run error for display. The server sends "Line 12:5 - message" plus error_line/error_col;
 * positions of 0 mean "no position".
 */
export function splitRunError(error: string, line?: number | null, col?: number | null): { line?: number; col?: number; message: string } {
  const m = /^(?:line\s+)?(\d+):(\d+)\s*(?:-|:)?\s*(.*)$/is.exec(error.trim());
  const l = line || (m ? Number(m[1]) : 0);
  const c = col || (m ? Number(m[2]) : 0);
  const message = (m ? m[3] : "") || (m ? error : error.trim());
  return l > 0 ? { line: l, col: c > 0 ? c : undefined, message } : { message };
}

export function formatBytes(n?: number | null): string {
  if (!n) return "—";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}
