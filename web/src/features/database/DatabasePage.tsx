// SPDX-License-Identifier: AGPL-3.0-only

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, Database as DbIcon, Folder, FolderOpen, Table2 as TableIcon, Lock, Play, Plus, RefreshCw, Trash2 } from "lucide-react";
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { LazyCodeEditor } from "../../components/editor/LazyCodeEditor";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../components/ui/Card";
import { ConfirmDialog, Dialog } from "../../components/ui/Dialog";
import { Input, Select, Textarea } from "../../components/ui/Input";
import { PagerFooter } from "../../components/ui/PagerFooter";
import { TabContent, Tabs } from "../../components/ui/Tabs";
import { useToast } from "../../components/ui/Toast";
import { UI_CONTRACT } from "../../contracts";
import { VIEW_TITLES, type RoutePageProps } from "../../router/routes";
import {
  cellText,
  dbApi,
  formatCell,
  localInputToMs,
  msToLocalInput,
  isBlob,
  isMasked,
  loadPageSize,
  PAGE_SIZES,
  savePageSize,
  type Cell,
  type ColumnInfo,
  type QueryResult,
  type Row,
  type DatabaseInfo,
  type TableInfo,
} from "./api";

const errText = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** Label for a screen hash route: "#books" -> "Host Books", "#settings/roles" -> "Settings › Roles and permissions". */
export function screenLabel(hash: string): string {
  let path = hash.replace(/^#/, "");
  path = UI_CONTRACT.routeAliases?.[path] ?? path;
  const [view, sub] = path.split("/");
  const title = VIEW_TITLES[view ?? ""] ?? view ?? path;
  if (!sub) return title;
  const item = UI_CONTRACT.settingsPages.flatMap((g) => g.items).find((i) => i.key === sub);
  return `${title} › ${item?.label ?? sub}`;
}

/** Screen links of a table, with aliases folded so one screen is listed once. */
function screenLinks(screens: string[]): { href: string; label: string }[] {
  const seen = new Set<string>();
  const out: { href: string; label: string }[] = [];
  for (const s of screens) {
    const path = s.replace(/^#/, "");
    const href = `#${UI_CONTRACT.routeAliases?.[path] ?? path}`;
    if (seen.has(href)) continue;
    seen.add(href);
    out.push({ href, label: screenLabel(s) });
  }
  return out;
}

const TREE_KEY = "virca.dbexplorer.collapsed";

function loadCollapsed(): Set<string> {
  try {
    const v = JSON.parse(localStorage.getItem(TREE_KEY) ?? "[]");
    return new Set(Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);
  } catch {
    return new Set();
  }
}

function saveCollapsed(s: Set<string>) {
  try {
    localStorage.setItem(TREE_KEY, JSON.stringify([...s]));
  } catch {
    // Storage may be unavailable; the tree still works for this visit.
  }
}

/** Tables of one database by purpose group, groups in name order with internals and "Other" last. */
export function groupTables(tables: TableInfo[]): { group: string; tables: TableInfo[] }[] {
  const by = new Map<string, TableInfo[]>();
  for (const t of tables) {
    const g = t.group || (t.name.startsWith("sqlite_") ? "SQLite internals" : "Other");
    by.set(g, [...(by.get(g) ?? []), t]);
  }
  const last = (g: string) => (g === "SQLite internals" ? 2 : g === "Other" ? 1 : 0);
  return [...by.entries()]
    .sort(([a], [b]) => last(a) - last(b) || a.localeCompare(b))
    .map(([group, ts]) => ({ group, tables: [...ts].sort((x, y) => x.name.localeCompare(y.name)) }));
}

function TableTree({ dbs, dbName, tableName }: { dbs: DatabaseInfo[]; dbName?: string; tableName?: string }) {
  const [collapsed, setCollapsed] = useState<Set<string>>(loadCollapsed);
  const toggle = (k: string) =>
    setCollapsed((prev) => {
      const next = new Set(prev);
      if (next.has(k)) next.delete(k);
      else next.add(k);
      saveCollapsed(next);
      return next;
    });
  // Opening a table expands its database and group once; after that they fold like any other node.
  const expandedFor = useRef("");
  useEffect(() => {
    if (!dbName || !tableName) return;
    // Only when a different table is opened, not on every refetch or render.
    const group = dbs.find((d) => d.name === dbName)?.tables.find((t) => t.name === tableName)?.group;
    const at = `${dbName}/${tableName}`;
    if (expandedFor.current === at || group === undefined) return;
    expandedFor.current = at;
    setCollapsed((prev) => {
      const keys = [dbName, ...(group ? [`${dbName}/${group}`] : [])].filter((k) => prev.has(k));
      if (keys.length === 0) return prev;
      const next = new Set(prev);
      keys.forEach((k) => next.delete(k));
      saveCollapsed(next);
      return next;
    });
  }, [dbs, dbName, tableName]);
  const leaf = (d: DatabaseInfo, t: TableInfo, depth: number) => {
    const active = d.name === dbName && t.name === tableName;
    return (
      <a
        key={t.name}
        href={`#database/${d.name}/${t.name}`}
        title={t.description}
        aria-current={active ? "page" : undefined}
        style={{ paddingLeft: `${0.75 + depth * 0.9}rem` }}
        className={`flex items-center justify-between gap-2 py-1 pr-3 hover:bg-[var(--bg-subtle)] ${active ? "bg-[var(--accent-soft)] text-[var(--accent)]" : "text-[var(--text-primary)]"}`}
      >
        <span className={`flex items-center gap-1 truncate ${active ? "font-semibold" : ""}`}>
          {t.read_only ? <Lock className="h-3 w-3 shrink-0 text-[var(--text-muted)]" aria-label="read-only" /> : <TableIcon className="h-3 w-3 shrink-0 text-[var(--text-muted)]" aria-hidden />}
          {t.name}
        </span>
        <span className="tabular-nums text-[var(--text-muted)]">{t.rows}</span>
      </a>
    );
  };
  const node = (key: string, label: ReactNode, count: number, depth: number, open: boolean) => {
    const top = depth === 0;
    const Icon = top ? DbIcon : open ? FolderOpen : Folder;
    return (
      <button
        type="button"
        aria-expanded={open}
        onClick={() => toggle(key)}
        style={{ paddingLeft: `${0.5 + depth * 0.9}rem` }}
        className={`flex w-full items-center justify-between gap-2 pr-3 text-left hover:bg-[var(--bg-subtle)] ${
          top ? "mt-1 border-y border-[var(--border-default)] bg-[var(--bg-subtle)] py-1.5 text-[13px] font-bold text-[var(--accent)]" : "py-1 font-semibold text-[var(--text-primary)]"
        }`}
      >
        <span className="flex items-center gap-1.5 truncate">
          {open ? <ChevronDown className="h-3 w-3 shrink-0" /> : <ChevronRight className="h-3 w-3 shrink-0" />}
          <Icon className={`h-3.5 w-3.5 shrink-0 ${top ? "" : "text-[var(--warn)]"}`} aria-hidden />
          {label}
        </span>
        <span className={`rounded-full px-1.5 tabular-nums ${top ? "bg-[var(--accent-soft)] text-[var(--accent)]" : "text-[var(--text-muted)] font-normal"}`} title={`${count} ${count === 1 ? "table" : "tables"}`}>{count} tbl</span>
      </button>
    );
  };
  return (
    <div role="tree" className="py-1">
      {dbs.map((d) => {
        const dk = d.name;
        const dOpen = !collapsed.has(dk);
        return (
          <div key={dk} role="treeitem" aria-expanded={dOpen}>
            {node(
              dk,
              <span>
                {d.name} {d.file && <span className="font-normal text-[var(--text-muted)]">({d.file})</span>}
              </span>,
              d.tables.length,
              0,
              dOpen,
            )}
            {dOpen &&
              groupTables(d.tables).map((g) => {
                const gk = `${d.name}/${g.group}`;
                const gOpen = !collapsed.has(gk);
                return (
                  <div key={gk} role="group">
                    {node(gk, <span>{g.group}</span>, g.tables.length, 1, gOpen)}
                    {gOpen && g.tables.map((t) => leaf(d, t, 2))}
                  </div>
                );
              })}
          </div>
        );
      })}
    </div>
  );
}

/** `sqlConsole` false leaves out the SQL tab (the VPILOT console's read-only explorer reuses this page). */
export function DatabasePage({ route, sqlConsole = true }: Pick<RoutePageProps, "route"> & Partial<Pick<RoutePageProps, "me">> & { sqlConsole?: boolean }) {
  const [dbName, tableName] = route.segments;
  const listQ = useQuery({ queryKey: ["admin", "db"], queryFn: dbApi.list });
  const [tab, setTab] = useState("rows");
  const dbs = listQ.data?.databases ?? [];
  const db = dbs.find((d) => d.name === dbName);
  const table = db?.tables.find((t) => t.name === tableName);

  return (
    <div className="grid gap-4 lg:grid-cols-[260px_minmax(0,1fr)]">
      <Card>
        <CardHeader>
          <CardTitle>Databases</CardTitle>
          <Button size="sm" variant="ghost" aria-label="Refresh" onClick={() => void listQ.refetch()}>
            <RefreshCw className="h-3.5 w-3.5" />
          </Button>
        </CardHeader>
        <CardBody className="p-0">
          {listQ.isLoading && <Skeleton className="m-3 h-40" />}
          {listQ.error && <p className="p-3 text-xs text-[var(--danger)]">{errText(listQ.error)}</p>}
          <nav aria-label="Tables" className="max-h-[75vh] overflow-y-auto text-xs">
            <TableTree dbs={dbs} dbName={dbName} tableName={tableName} />
          </nav>
        </CardBody>
      </Card>

      {sqlConsole ? (
        <Tabs
          value={tab}
          onValueChange={setTab}
          items={[
            { value: "rows", label: "Rows" },
            { value: "sql", label: "SQL console" },
          ]}
        >
          <TabContent value="rows" className="mt-3">
            {db && table ? (
            <TableRows key={`${db.name}/${table.name}`} db={db.name} table={table} pageMax={listQ.data?.page_max ?? 500} browseOnly={!sqlConsole} />
          ) : (
            <EmptyState
              title="Choose a table"
              description={sqlConsole
                ? "Pick a table on the left to browse its rows. Locked tables are read-only here (accounts, sessions, roles, tokens, settings, the audit log)."
                : "Pick a table on the left to browse its rows. Everything is read-only here and secret values are masked."}
            />
          )}
          </TabContent>
          <TabContent value="sql" className="mt-3">
            <SqlConsole
              dbs={dbs.map((d) => d.name)}
              initialDb={db?.name ?? dbs[0]?.name ?? "main"}
              maxRows={listQ.data?.query_max_rows ?? 1000}
              timeoutSec={listQ.data?.query_timeout_sec ?? 10}
            />
          </TabContent>
        </Tabs>
      ) : (
        <div className="min-w-0">
          {db && table ? (
            <TableRows key={`${db.name}/${table.name}`} db={db.name} table={table} pageMax={listQ.data?.page_max ?? 500} browseOnly={!sqlConsole} />
          ) : (
            <EmptyState
              title="Choose a table"
              description={sqlConsole
                ? "Pick a table on the left to browse its rows. Locked tables are read-only here (accounts, sessions, roles, tokens, settings, the audit log)."
                : "Pick a table on the left to browse its rows. Everything is read-only here and secret values are masked."}
            />
          )}
        </div>
      )}
    </div>
  );
}

// ---- rows -------------------------------------------------------------------

/** `browseOnly`: no insert, delete or selection (a database that is read-only as a whole). */
function TableRows({ db, table, pageMax, browseOnly = false }: { db: string; table: TableInfo; pageMax: number; browseOnly?: boolean }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [pageSize, setPageSize] = useState(() => Math.min(loadPageSize(), pageMax));
  const [page, setPage] = useState(0);
  const [sort, setSort] = useState<{ col: string; dir: "asc" | "desc" } | null>(null);
  const [filterCol, setFilterCol] = useState("");
  const [filterText, setFilterText] = useState("");
  const [filter, setFilter] = useState("");
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [editing, setEditing] = useState<Row | null>(null);
  const [inserting, setInserting] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);

  const params = { offset: page * pageSize, limit: pageSize, sort: sort?.col, dir: sort?.dir, filterCol, filter };
  const rowsQ = useQuery({
    queryKey: ["admin", "db", db, table.name, params],
    queryFn: () => dbApi.rows(db, table.name, params),
  });
  useEffect(() => setSelected(new Set()), [rowsQ.data]);

  const data = rowsQ.data;
  const total = data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / pageSize));
  const readOnly = data?.read_only ?? table.read_only;
  const rows = data?.rows ?? [];
  const columns = data?.columns ?? table.columns;
  const allOnPage = rows.length > 0 && rows.every((r) => selected.has(r.hash));

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["admin", "db"] });
  };

  const del = useMutation({
    mutationFn: () =>
      dbApi.remove(
        db,
        table.name,
        rows.filter((r) => selected.has(r.hash) && r.key).map((r) => ({ key: r.key!, hash: r.hash })),
      ),
    onSuccess: (r) => {
      toast.push(`Deleted ${r.deleted} row${r.deleted === 1 ? "" : "s"}.`, "ok");
      setConfirmDelete(false);
      refresh();
    },
    onError: (e) => {
      toast.push(errText(e), "error");
      setConfirmDelete(false);
      refresh();
    },
  });

  const toggleSort = (col: ColumnInfo) => {
    if (col.secret) return;
    setPage(0);
    setSort((s) => (s?.col !== col.name ? { col: col.name, dir: "asc" } : s.dir === "asc" ? { col: col.name, dir: "desc" } : null));
  };

  return (
    <Card>
      <CardHeader className="flex-wrap">
        <div>
          <CardTitle className="flex items-center gap-2">
            {db}.{table.name}
            {readOnly && (
              <Badge tone="neutral">
                <Lock className="h-3 w-3" aria-hidden /> Read-only
              </Badge>
            )}
          </CardTitle>
          {(table.description || (table.screens?.length ?? 0) > 0) && (
            <p className="m-0 mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-[var(--text-secondary)]">
              {table.description && <span>{table.description}</span>}
              {screenLinks(table.screens ?? []).map((l) => (
                <a
                  key={l.href}
                  href={l.href}
                  className="rounded border border-[var(--border-default)] px-1.5 py-0.5 text-[var(--accent)] no-underline hover:bg-[var(--bg-subtle)]"
                  title={`Open ${l.label}`}
                >
                  {l.label} →
                </a>
              ))}
            </p>
          )}
          <p className="m-0 mt-0.5 text-xs text-[var(--text-muted)]">
            {total} rows{readOnly && table.read_only_reason ? ` · read-only here (${table.read_only_reason})` : ""}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Select aria-label="Filter column" value={filterCol} onChange={(e) => setFilterCol(e.target.value)} className="w-36">
            <option value="">Filter column…</option>
            {columns.filter((c) => !c.secret).map((c) => (
              <option key={c.name} value={c.name}>
                {c.name}
              </option>
            ))}
          </Select>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              setPage(0);
              setFilter(filterText);
            }}
          >
            <Input
              aria-label="Filter text"
              placeholder="contains…"
              value={filterText}
              onChange={(e) => setFilterText(e.target.value)}
              className="w-40"
            />
          </form>
          {!browseOnly && (
            <>
              <Button size="sm" onClick={() => setInserting(true)} disabled={readOnly}>
                <Plus className="h-3.5 w-3.5" /> Insert row
              </Button>
              <Button size="sm" variant="danger" onClick={() => setConfirmDelete(true)} disabled={readOnly || selected.size === 0}>
                <Trash2 className="h-3.5 w-3.5" /> Delete selected{selected.size ? ` (${selected.size})` : ""}
              </Button>
            </>
          )}
        </div>
      </CardHeader>
      <CardBody className="p-0">
        {rowsQ.error && <p className="p-3 text-xs text-[var(--danger)]">{errText(rowsQ.error)}</p>}
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-[var(--border-default)] text-left">
                {!browseOnly && <th className="w-8 px-2 py-1.5">
                  <input
                    type="checkbox"
                    aria-label="Select all on this page"
                    checked={allOnPage}
                    disabled={readOnly || rows.length === 0}
                    onChange={() => setSelected(allOnPage ? new Set() : new Set(rows.map((r) => r.hash)))}
                  />
                </th>}
                {columns.map((c) => (
                  <th key={c.name} className="whitespace-nowrap px-2 py-1.5 font-semibold">
                    <button
                      type="button"
                      className={c.secret ? "cursor-default" : "cursor-pointer hover:underline"}
                      onClick={() => toggleSort(c)}
                      title={[c.label, c.description, `${c.kind}${c.type ? ` · ${c.type}` : ""}`].filter(Boolean).join("\n")}
                    >
                      {c.name}
                      {c.pk > 0 && " 🔑"}
                      {sort?.col === c.name && (sort.dir === "asc" ? " ▲" : " ▼")}
                    </button>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr
                  key={r.hash + JSON.stringify(r.key)}
                  className="cursor-pointer border-b border-[var(--border-default)] hover:bg-[var(--bg-subtle)]"
                  onClick={() => setEditing(r)}
                >
                  {!browseOnly && <td className="px-2 py-1" onClick={(e) => e.stopPropagation()}>
                    <input
                      type="checkbox"
                      aria-label="Select row"
                      disabled={readOnly || !r.key}
                      checked={selected.has(r.hash)}
                      onChange={() =>
                        setSelected((s) => {
                          const n = new Set(s);
                          if (n.has(r.hash)) n.delete(r.hash);
                          else n.add(r.hash);
                          return n;
                        })
                      }
                    />
                  </td>}
                  {r.values.map((v, i) => (
                    <td
                      key={i}
                      className={`max-w-[280px] truncate px-2 py-1 font-mono ${v === null || isMasked(v) || isBlob(v) ? "text-[var(--text-muted)]" : ""}`}
                    >
                      {formatCell(columns[i], v)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
          {data && rows.length === 0 && <p className="p-4 text-center text-xs text-[var(--text-muted)]">No rows.</p>}
        </div>
        <PagerFooter
          page={page}
          pages={pages}
          total={total}
          unit="rows"
          pageSize={pageSize}
          sizes={PAGE_SIZES.filter((n) => n <= pageMax)}
          onPageSize={(n) => {
            setPageSize(n);
            savePageSize(n);
            setPage(0);
          }}
          onPage={setPage}
        />
      </CardBody>

      {editing && (
        <RowEditor
          db={db}
          table={table.name}
          columns={columns}
          row={editing}
          readOnly={readOnly || !editing.key}
          onClose={() => setEditing(null)}
          onDone={() => {
            setEditing(null);
            refresh();
          }}
        />
      )}
      {inserting && (
        <RowEditor
          db={db}
          table={table.name}
          columns={columns}
          row={null}
          readOnly={false}
          onClose={() => setInserting(false)}
          onDone={() => {
            setInserting(false);
            refresh();
          }}
        />
      )}
      <ConfirmDialog
        open={confirmDelete}
        onOpenChange={setConfirmDelete}
        title={`Delete ${selected.size} row${selected.size === 1 ? "" : "s"}?`}
        description={`From ${db}.${table.name}. This cannot be undone; each row is written to the audit log.`}
        confirmLabel="Delete"
        busy={del.isPending}
        onConfirm={() => del.mutate()}
      />
    </Card>
  );
}

// ---- row editor -------------------------------------------------------------

interface Field {
  text: string;
  isNull: boolean;
}

function initialField(c: Cell): Field {
  if (c === null) return { text: "", isNull: true };
  if (typeof c === "object") return { text: "", isNull: false };
  return { text: String(c), isNull: false };
}

const INTEGER_KINDS = new Set(["integer", "id", "timestamp_ms", "duration_ms", "duration_sec", "bool"]);

function numericKind(col: ColumnInfo): "int" | "real" | null {
  if (INTEGER_KINDS.has(col.kind)) return "int";
  if (col.kind === "number") return "real";
  return null;
}

/** Field value as JSON for the server, in the stored form for the column kind. */
export function fieldValue(col: ColumnInfo, f: Field): unknown {
  if (f.isNull) return null;
  const kind = numericKind(col);
  const t = f.text.trim();
  if (kind === "int" && /^-?\d+$/.test(t)) return Number(t);
  if (kind === "real" && t !== "" && !Number.isNaN(Number(t))) return Number(t);
  return f.text;
}

/** Why a field cannot be saved, or "" when it can. */
export function fieldProblem(col: ColumnInfo, f: Field): string {
  if (f.isNull) return "";
  if (col.kind === "json") {
    try {
      JSON.parse(f.text);
    } catch {
      return "not valid JSON";
    }
  }
  const kind = numericKind(col);
  if (kind === "int" && !/^-?\d+$/.test(f.text.trim())) return "a whole number is needed";
  if (kind === "real" && (f.text.trim() === "" || Number.isNaN(Number(f.text)))) return "a number is needed";
  return "";
}

function FieldInput({ id, col, f, set }: { id: string; col: ColumnInfo; f: Field; set: (f: Partial<Field>) => void }) {
  const mono = "font-mono text-xs";
  switch (col.kind) {
    case "bool":
      return (
        <label className="flex items-center gap-2 text-xs">
          <input id={id} type="checkbox" checked={f.text === "1"} disabled={f.isNull} onChange={(e) => set({ text: e.target.checked ? "1" : "0" })} />
          {f.text === "1" ? "yes (1)" : "no (0)"}
        </label>
      );
    case "enum": {
      const opts = col.values.includes(f.text) ? col.values : [f.text, ...col.values];
      return (
        <Select id={id} value={f.text} disabled={f.isNull} onChange={(e) => set({ text: e.target.value })}>
          {opts.map((v) => (
            <option key={v} value={v}>
              {v === "" ? "(empty)" : v}
            </option>
          ))}
        </Select>
      );
    }
    case "timestamp_ms": {
      const n = Number(f.text);
      return (
        <div className="flex items-center gap-2">
          <Input
            id={id}
            type="datetime-local"
            step={1}
            className={mono}
            disabled={f.isNull}
            value={f.text !== "" && n > 0 ? msToLocalInput(n) : ""}
            onChange={(e) => {
              const ms = localInputToMs(e.target.value);
              set({ text: ms === null ? "0" : String(ms) });
            }}
          />
          <span className="text-xs text-[var(--text-muted)]">{f.text || "0"} ms</span>
        </div>
      );
    }
    case "json":
    case "multiline":
      return <Textarea id={id} rows={col.kind === "json" ? 8 : 5} className={mono} value={f.text} disabled={f.isNull} onChange={(e) => set({ text: e.target.value })} />;
    default: {
      const num = numericKind(col);
      if (!num && (f.text.length > 80 || f.text.includes("\n"))) {
        return <Textarea id={id} rows={5} className={mono} value={f.text} disabled={f.isNull} onChange={(e) => set({ text: e.target.value })} />;
      }
      return (
        <Input
          id={id}
          type={num ? "number" : "text"}
          step={num === "real" ? "any" : undefined}
          className={mono}
          value={f.isNull ? "" : f.text}
          placeholder={f.isNull ? "NULL" : (col.default ?? "")}
          disabled={f.isNull}
          onChange={(e) => set({ text: e.target.value })}
        />
      );
    }
  }
}

function RowEditor({
  db,
  table,
  columns,
  row,
  readOnly,
  onClose,
  onDone,
}: {
  db: string;
  table: string;
  columns: ColumnInfo[];
  row: Row | null;
  readOnly: boolean;
  onClose: () => void;
  onDone: () => void;
}) {
  const toast = useToast();
  const original = useMemo(
    () => columns.map((_c, i) => (row ? initialField(row.values[i] ?? null) : { text: "", isNull: false })),
    [columns, row],
  );
  const [fields, setFields] = useState<Field[]>(original);
  const [touched, setTouched] = useState<Set<number>>(new Set());
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [error, setError] = useState("");

  const locked = (i: number) => {
    const c = columns[i]!;
    const v = row?.values[i] ?? null;
    const kindLocked = c.kind === "secret" || c.kind === "readonly" || (c.kind === "id" && row !== null);
    return readOnly || c.secret || kindLocked || (row !== null && (isMasked(v) || isBlob(v)));
  };
  const changed = columns
    .map((_c, i) => i)
    .filter((i) => !locked(i) && (row ? fields[i]!.text !== original[i]!.text || fields[i]!.isNull !== original[i]!.isNull : touched.has(i)));

  const problems = changed.map((i) => fieldProblem(columns[i]!, fields[i]!)).filter(Boolean);
  const set = (i: number, f: Partial<Field>) => {
    setFields((all) => all.map((x, j) => (j === i ? { ...x, ...f } : x)));
    setTouched((t) => new Set(t).add(i));
  };

  const save = useMutation({
    mutationFn: async (): Promise<unknown> => {
      const values: Record<string, unknown> = {};
      for (const i of changed) values[columns[i]!.name] = fieldValue(columns[i]!, fields[i]!);
      return row ? dbApi.update(db, table, row.key!, row.hash, values) : dbApi.insert(db, table, values);
    },
    onSuccess: () => {
      toast.push(row ? "Row saved." : "Row inserted.", "ok");
      onDone();
    },
    onError: (e) => setError(errText(e)),
  });
  const del = useMutation({
    mutationFn: () => dbApi.remove(db, table, [{ key: row!.key!, hash: row!.hash }]),
    onSuccess: () => {
      toast.push("Row deleted.", "ok");
      onDone();
    },
    onError: (e) => {
      setConfirmDelete(false);
      setError(errText(e));
    },
  });

  return (
    <Dialog
      open
      onOpenChange={(o) => !o && onClose()}
      title={row ? `${table} row` : `Insert into ${table}`}
      description={readOnly ? "Read-only here." : row ? "Only changed columns are sent; the save fails if the row changed meanwhile." : "Columns you leave untouched get their default."}
      maxWidth="max-w-2xl"
      footer={
        <>
          {row && !readOnly && (
            <Button variant="danger" className="mr-auto" onClick={() => setConfirmDelete(true)}>
              <Trash2 className="h-3.5 w-3.5" /> Delete
            </Button>
          )}
          <Button variant="secondary" onClick={onClose}>
            {readOnly ? "Close" : "Cancel"}
          </Button>
          {!readOnly && (
            <Button variant="primary" disabled={save.isPending || problems.length > 0 || (row !== null && changed.length === 0)} onClick={() => save.mutate()}>
              {row ? "Save" : "Insert"}
            </Button>
          )}
        </>
      }
    >
      {error && <p className="mb-3 rounded bg-[var(--danger-soft)] p-2 text-xs text-[var(--danger)]">{error}</p>}
      <div className="grid gap-3">
        {columns.map((c, i) => {
          const f = fields[i]!;
          const v = row?.values[i] ?? null;
          const lock = locked(i);
          const id = `dbcol-${i}`;
          const problem = lock ? "" : fieldProblem(c, f);
          return (
            <div key={c.name} className="grid gap-1">
              <div className="flex items-center justify-between text-xs">
                <label htmlFor={id} className="font-medium" title={c.description || undefined}>
                  {c.name}{" "}
                  <span className="font-normal text-[var(--text-muted)]">
                    {c.kind}
                    {c.pk > 0 ? " · key" : ""}
                    {c.notnull ? " · not null" : ""}
                  </span>
                </label>
                {!lock && !c.notnull && (
                  <label className="flex items-center gap-1 text-[var(--text-muted)]">
                    <input type="checkbox" aria-label={`${c.name} NULL`} checked={f.isNull} onChange={(e) => set(i, { isNull: e.target.checked })} />
                    NULL
                  </label>
                )}
              </div>
              {c.description && <p className="m-0 text-[11px] text-[var(--text-muted)]">{c.description}</p>}
              {lock && row ? (
                <div className="rounded border border-[var(--border-default)] bg-[var(--bg-subtle)] px-2 py-1 font-mono text-xs text-[var(--text-muted)]">
                  {formatCell(c, v)}
                  {(c.secret || isMasked(v)) && " · secret, not editable here"}
                </div>
              ) : lock ? (
                <div className="text-xs text-[var(--text-muted)]">{c.kind === "id" ? "set by the database" : "not settable here"}</div>
              ) : (
                <FieldInput id={id} col={c} f={f} set={(x) => set(i, x)} />
              )}
              {problem && (row ? changed.includes(i) : touched.has(i)) && <p className="m-0 text-[11px] text-[var(--danger)]">{problem}</p>}
            </div>
          );
        })}
      </div>
      <ConfirmDialog
        open={confirmDelete}
        onOpenChange={setConfirmDelete}
        title="Delete this row?"
        description={`From ${db}.${table}. This cannot be undone.`}
        confirmLabel="Delete"
        busy={del.isPending}
        onConfirm={() => del.mutate()}
      />
    </Dialog>
  );
}

// ---- SQL console ------------------------------------------------------------

function SqlConsole({ dbs, initialDb, maxRows, timeoutSec }: { dbs: string[]; initialDb: string; maxRows: number; timeoutSec: number }) {
  const [db, setDb] = useState(initialDb);
  const [sql, setSql] = useState("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name");
  const run = useMutation({ mutationFn: () => dbApi.query(db, sql) });
  const res: QueryResult | undefined = run.data;

  return (
    <Card>
      <CardHeader className="flex-wrap">
        <div>
          <CardTitle>SQL console</CardTitle>
          <p className="m-0 mt-0.5 text-xs text-[var(--text-muted)]">
            One read-only statement (SELECT, WITH, PRAGMA, EXPLAIN). At most {maxRows} rows and {timeoutSec} s. Secret columns read as NULL.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Select aria-label="Database" value={db} onChange={(e) => setDb(e.target.value)} className="w-32">
            {dbs.map((d) => (
              <option key={d}>{d}</option>
            ))}
          </Select>
          <Button variant="primary" size="sm" disabled={run.isPending || !sql.trim()} onClick={() => run.mutate()}>
            <Play className="h-3.5 w-3.5" /> Run
          </Button>
        </div>
      </CardHeader>
      <CardBody>
        <LazyCodeEditor value={sql} onChange={setSql} language="sql" minHeight="120px" ariaLabel="SQL" />
        {run.error && <p className="mt-3 text-xs text-[var(--danger)]">{errText(run.error)}</p>}
        {res && (
          <div className="mt-3">
            <p className="m-0 mb-2 text-xs text-[var(--text-muted)]">
              {res.rows.length} row{res.rows.length === 1 ? "" : "s"} in {res.elapsed_ms} ms
              {res.truncated && ` · stopped at ${res.max_rows} rows`}
              {res.secret_columns_hidden && " · secret columns hidden"}
            </p>
            <div className="max-h-[50vh] overflow-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-[var(--border-default)] text-left">
                    {res.columns.map((c, i) => (
                      <th key={i} className="whitespace-nowrap px-2 py-1.5 font-semibold">
                        {c}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {res.rows.map((r, i) => (
                    <tr key={i} className="border-b border-[var(--border-default)]">
                      {r.map((v, j) => (
                        <td key={j} className="max-w-[320px] truncate px-2 py-1 font-mono">
                          {cellText(v)}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </CardBody>
    </Card>
  );
}

