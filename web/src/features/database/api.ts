// SPDX-License-Identifier: AGPL-3.0-only

import { api } from "../../api/client";

/** A cell as the server sends it: secrets come masked, blobs as their size. */
export type Cell = null | number | string | { masked: true; len: number } | { blob: number };
export type RowKey = Record<string, Cell>;

export interface ColumnInfo {
  name: string;
  type: string;
  pk: number;
  notnull: boolean;
  secret: boolean;
  default?: string | null;
  /** Meaning of the value, from the server's schema catalog (falls back to the SQLite type). */
  kind: ColumnKind;
  label: string;
  description: string;
  values: string[];
}

export type ColumnKind =
  | "text" | "multiline" | "json" | "integer" | "number" | "bool" | "enum" | "timestamp_ms"
  | "duration_ms" | "duration_sec" | "id" | "ref" | "secret" | "readonly";

export interface TableInfo {
  name: string;
  description: string;
  rows: number;
  without_rowid: boolean;
  read_only: boolean;
  read_only_reason: string | null;
  /** Web screens (hash routes) that show or change this table's data. */
  screens: string[];
  /** What the table is for; the tree is database > group > table. */
  group: string;
  key: string[] | null;
  columns: ColumnInfo[];
  indexes: { name: string; unique: boolean; origin: string; columns: (string | null)[] }[];
}

export interface DatabaseInfo {
  name: string;
  file: string | null;
  tables: TableInfo[];
}

export interface DatabaseList {
  databases: DatabaseInfo[];
  page_max: number;
  query_max_rows: number;
  query_timeout_sec: number;
}

export interface Row {
  key: RowKey | null;
  hash: string;
  values: Cell[];
}

export interface RowsPage {
  table: string;
  columns: ColumnInfo[];
  key: string[] | null;
  read_only: boolean;
  total: number;
  offset: number;
  limit: number;
  rows: Row[];
}

export interface QueryResult {
  columns: string[];
  rows: Cell[][];
  truncated: boolean;
  max_rows: number;
  elapsed_ms: number;
  secret_columns_hidden: boolean;
}

export interface RowsParams {
  offset: number;
  limit: number;
  sort?: string;
  dir?: "asc" | "desc";
  filterCol?: string;
  filter?: string;
}

const base = (db: string, table: string) => `/api/admin/db/${encodeURIComponent(db)}/${encodeURIComponent(table)}`;

export const dbApi = {
  list: () => api.get<DatabaseList>("/api/admin/db"),
  rows: (db: string, table: string, p: RowsParams) => {
    const q = new URLSearchParams({ offset: String(p.offset), limit: String(p.limit) });
    if (p.sort) {
      q.set("sort", p.sort);
      q.set("dir", p.dir ?? "asc");
    }
    if (p.filterCol && p.filter) {
      q.set("filter_col", p.filterCol);
      q.set("filter", p.filter);
    }
    return api.get<RowsPage>(`${base(db, table)}/rows?${q.toString()}`);
  },
  update: (db: string, table: string, key: RowKey, hash: string, values: Record<string, unknown>) =>
    api.put<{ updated: number }>(`${base(db, table)}/rows`, { key, hash, values }),
  insert: (db: string, table: string, values: Record<string, unknown>) =>
    api.post<{ inserted: number }>(`${base(db, table)}/rows`, { values }),
  remove: (db: string, table: string, rows: { key: RowKey; hash: string }[]) =>
    api.post<{ deleted: number }>(`${base(db, table)}/delete`, { rows }),
  query: (db: string, sql: string) => api.post<QueryResult>(`/api/admin/db/${encodeURIComponent(db)}/query`, { sql }),
};

export function isMasked(c: Cell): c is { masked: true; len: number } {
  return typeof c === "object" && c !== null && "masked" in c;
}

export function isBlob(c: Cell): c is { blob: number } {
  return typeof c === "object" && c !== null && "blob" in c;
}

export function cellText(c: Cell): string {
  if (c === null) return "NULL";
  if (isMasked(c)) return `•••• (${c.len})`;
  if (isBlob(c)) return `<blob ${c.blob} B>`;
  return String(c);
}

const pad = (n: number) => String(n).padStart(2, "0");

/** Epoch ms as the value of a `datetime-local` input (local time, seconds). */
export function msToLocalInput(ms: number): string {
  const d = new Date(ms);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function localInputToMs(s: string): number | null {
  const t = new Date(s).getTime();
  return Number.isNaN(t) ? null : t;
}

/** A cell formatted by its column kind (dates, booleans, durations). */
export function formatCell(col: Pick<ColumnInfo, "kind"> | undefined, c: Cell): string {
  if (typeof c === "number" && col) {
    if (col.kind === "timestamp_ms") return c > 0 ? msToLocalInput(c).replace("T", " ") : "—";
    if (col.kind === "bool") return c ? "yes" : "no";
    if (col.kind === "duration_sec") return `${c} s`;
    if (col.kind === "duration_ms") return `${c} ms`;
  }
  return cellText(c);
}

export const PAGE_SIZES = [20, 50, 100, 200, 500] as const;
const PAGE_SIZE_KEY = "virca.database.pageSize";

export function loadPageSize(): number {
  try {
    const n = Number(window.localStorage.getItem(PAGE_SIZE_KEY));
    return (PAGE_SIZES as readonly number[]).includes(n) ? n : 50;
  } catch {
    return 50;
  }
}

export function savePageSize(n: number): void {
  try {
    window.localStorage.setItem(PAGE_SIZE_KEY, String(n));
  } catch {
    // Storage may be unavailable (private window); the choice then lasts for this visit only.
  }
}
