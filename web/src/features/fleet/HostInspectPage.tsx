// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, Play, Search } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { api } from "../../api/client";
import { hostsQueryOptions } from "../../api/queries";
import { PageLayout } from "../../components/layout/PageLayout";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../components/ui/Card";
import { Input } from "../../components/ui/Input";
import { ago, cn } from "../../lib/format";
import { navigate } from "../../router/hashRouter";
import type { RoutePageProps } from "../../router/routes";

export const INSPECT_KINDS = [
  { kind: "usage", label: "Usage" },
  { kind: "process.list", label: "Processes" },
  { kind: "filesystem", label: "Filesystems" },
  { kind: "nic", label: "Network interfaces" },
  { kind: "package.list", label: "Packages" },
] as const;

export type InspectKind = (typeof INSPECT_KINDS)[number]["kind"];

interface InspectResultPayload {
  kind: string;
  ok: boolean;
  took_ms?: number;
  truncated?: boolean;
  error?: string;
  data?: unknown;
}

interface InspectResponse {
  host?: { vid: string; hostname: string; group: string };
  result: InspectResultPayload;
}

interface UsageData {
  cpu_pct: number;
  cores: number;
  load_avg: { "1m": number; "5m": number; "15m": number };
  memory: { used_kb: number; total_kb: number };
  swap: { used_kb: number; total_kb: number };
  sample_sec: number;
  network: {
    rx_bytes_per_sec: number;
    tx_bytes_per_sec: number;
    interfaces: Array<{ name: string; rx_bytes_per_sec: number; tx_bytes_per_sec: number }>;
  };
}

const TABLE_COLUMNS: Record<Exclude<InspectKind, "usage">, string[]> = {
  "process.list": ["pid", "user", "cpu_pct", "rss_kb", "name", "cmd"],
  filesystem: ["mount_point", "device", "fs_type", "used_pct", "total_kb", "free_kb", "read_only"],
  nic: ["name", "mac", "ips", "rx_bytes_total", "tx_bytes_total"],
  "package.list": ["source", "name", "version"],
};

const DEFAULT_SORT: Record<Exclude<InspectKind, "usage">, { key: string; dir: "asc" | "desc" }> = {
  "process.list": { key: "cpu_pct", dir: "desc" },
  filesystem: { key: "used_pct", dir: "desc" },
  nic: { key: "name", dir: "asc" },
  "package.list": { key: "name", dir: "asc" },
};

const DESC_COLUMNS = new Set([
  "cpu_pct",
  "rss_kb",
  "used_pct",
  "total_kb",
  "free_kb",
  "rx_bytes_total",
  "tx_bytes_total",
]);

function fmtKb(kb: number): string {
  if (kb >= 1048576) return `${(kb / 1048576).toFixed(1)} GB`;
  if (kb >= 1024) return `${(kb / 1024).toFixed(1)} MB`;
  return `${kb} KB`;
}

function fmtRate(b: number): string {
  if (b >= 1048576) return `${(b / 1048576).toFixed(1)} MB/s`;
  if (b >= 1024) return `${(b / 1024).toFixed(1)} KB/s`;
  return `${b} B/s`;
}

function fmtPct(used: number, total: number): string {
  if (!total) return "—";
  return `${((used * 100) / total).toFixed(1)}%`;
}

function formatCell(col: string, val: unknown): string {
  if (val === null || val === undefined) return "";
  if (Array.isArray(val)) return val.map(String).join(", ");
  if (typeof val === "boolean") return val ? "yes" : "";
  if (typeof val === "number") {
    if (col.endsWith("_kb")) return fmtKb(val);
    if (col.endsWith("bytes_per_sec")) return fmtRate(val);
    return String(val);
  }
  return String(val);
}

export interface HostInspectPageProps extends RoutePageProps {
  hostId?: string;
}

export function HostInspectPage({ me, route, hostId: hostIdProp }: HostInspectPageProps) {
  const hostId = hostIdProp || (route.segments[0] === "inspect" ? route.segments[1] : route.segments[0]) || "";
  const [kind, setKind] = useState<InspectKind>("usage");
  const [runSeq, setRunSeq] = useState(0);
  const [search, setSearch] = useState("");
  const [sortMap, setSortMap] = useState<Record<string, { key: string; dir: "asc" | "desc" }>>({});
  const [expandedRow, setExpandedRow] = useState<number | null>(null);

  const canInspect = me.permissions.includes("host.inspect");

  const hostsQ = useQuery({
    ...hostsQueryOptions,
    enabled: me.permissions.includes("view"),
  });

  const host = hostsQ.data?.find((h) => h.virca_id === hostId || h.hostname === hostId);
  useEffect(() => {
    if (hostsQ.isSuccess && !host) navigate("hosts", true);
  }, [hostsQ.isSuccess, host]);

  const inspectQ = useQuery({
    queryKey: ["fleet", "host-inspect", hostId, kind, runSeq],
    queryFn: () =>
      api.post<InspectResponse>(`/api/hosts/${encodeURIComponent(hostId)}/inspect`, {
        kind,
        args: { limit: 1000 },
      }),
    enabled: Boolean(host) && canInspect,
    retry: false,
  });

  const hostMeta = {
    hostname: host?.hostname ?? hostId,
    group: host?.action_group,
    vid: host?.virca_id ?? hostId,
    os: [host?.os_type, host?.os_arch].filter(Boolean).join("/"),
  };
  const result = inspectQ.data?.result;
  const tableKind = kind === "usage" ? null : kind;
  const sort = tableKind ? sortMap[tableKind] || DEFAULT_SORT[tableKind] : null;

  const sortedRows = useMemo(() => {
    if (!tableKind || !result?.ok || !Array.isArray(result.data)) return [];
    const rows = result.data as Array<Record<string, unknown>>;
    const q = search.trim().toLowerCase();
    const filtered = q ? rows.filter((r) => JSON.stringify(r).toLowerCase().includes(q)) : rows;
    if (!sort) return filtered;
    return [...filtered].sort((a, b) => {
      const av = Array.isArray(a[sort.key]) ? (a[sort.key] as unknown[]).join(",") : (a[sort.key] ?? "");
      const bv = Array.isArray(b[sort.key]) ? (b[sort.key] as unknown[]).join(",") : (b[sort.key] ?? "");
      const cmp =
        typeof av === "number" && typeof bv === "number"
          ? av - bv
          : String(av).localeCompare(String(bv), undefined, { numeric: true });
      return sort.dir === "asc" ? cmp : -cmp;
    });
  }, [tableKind, result, search, sort]);

  if (!canInspect) {
    return (
      <PageLayout archetype={kind === "usage" ? "dashboard" : "fluid"}>
        <EmptyState
          title="Host inspection unavailable"
          description="Your account requires the host.inspect permission."
          action={<Button onClick={() => navigate("#hosts")}>Back to Hosts</Button>}
        />
      </PageLayout>
    );
  }

  if (!hostId) {
    return (
      <PageLayout archetype={kind === "usage" ? "dashboard" : "fluid"}>
        <EmptyState
          title="No host selected"
          description="Choose a connected host from the Hosts page to inspect it."
          action={<Button onClick={() => navigate("#hosts")}>All Hosts</Button>}
        />
      </PageLayout>
    );
  }

  function toggleSort(col: string) {
    if (!tableKind) return;
    const current = sortMap[tableKind] || DEFAULT_SORT[tableKind];
    const nextDir: "asc" | "desc" =
      current.key === col ? (current.dir === "asc" ? "desc" : "asc") : DESC_COLUMNS.has(col) ? "desc" : "asc";
    setSortMap((prev) => ({ ...prev, [tableKind]: { key: col, dir: nextDir } }));
  }

  return (
    <PageLayout archetype={kind === "usage" ? "dashboard" : "fluid"} className="space-y-4" data-testid="host-inspect-page">
      <Card>
        <CardHeader>
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <Button size="sm" variant="ghost" onClick={() => navigate("#hosts")}>
                <ArrowLeft className="h-3.5 w-3.5" />
                Hosts
              </Button>
              <CardTitle>Inspect {hostMeta.hostname}</CardTitle>
              {hostMeta.group && <Badge tone="neutral">{hostMeta.group}</Badge>}
              {hostMeta.os && <Badge tone="neutral">{hostMeta.os}</Badge>}
            </div>
            <div className="mt-1 text-xs text-[var(--text-muted)] font-mono">{hostMeta.vid}</div>
            {host && (
              <div className="mt-1 text-xs text-[var(--ink-2)]">
                Last seen {ago(host.last_seen_ms)}
                {host.run_user && (
                  <>
                    {" "}
                    · User <code>{host.run_user}</code>
                  </>
                )}
              </div>
            )}
          </div>
          <Button size="sm" variant="secondary" onClick={() => setRunSeq((n) => n + 1)} disabled={inspectQ.isFetching}>
            <Play className="h-3.5 w-3.5" />
            Run again
          </Button>
        </CardHeader>

        <CardBody className="space-y-4">
          <p className="m-0 text-xs text-[var(--text-muted)]">
            Read-only snapshots taken live by vgent on the host. Command lines have secrets masked and nothing is
            persisted except an audit entry.
          </p>

          {/* Kind tabs */}
          <div className="flex flex-wrap items-center gap-1.5" role="tablist" aria-label="Inspection kinds">
            {INSPECT_KINDS.map((item) => {
              const active = kind === item.kind;
              return (
                <button
                  key={item.kind}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  data-testid={`inspect-tab-${item.kind}`}
                  onClick={() => {
                    setKind(item.kind);
                    setSearch("");
                    setExpandedRow(null);
                  }}
                  className={cn(
                    "rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer",
                    active
                      ? "bg-[var(--accent)] text-white border-transparent"
                      : "bg-[var(--bg-surface)] text-[var(--text-secondary)] border-[var(--border-default)] hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)]",
                  )}
                >
                  {item.label}
                </button>
              );
            })}
          </div>

          {/* Result area */}
          {inspectQ.isLoading || inspectQ.isFetching ? (
            <div className="space-y-3">
              <p className="m-0 text-xs text-[var(--text-muted)]">Running {kind}…</p>
              <Skeleton className="h-32 w-full rounded-xl" />
            </div>
          ) : inspectQ.isError ? (
            <div className="rounded-lg border border-[var(--danger)]/40 bg-[var(--danger-soft)]/30 p-3 text-xs text-[var(--danger)]">
              {inspectQ.error instanceof Error ? inspectQ.error.message : "Inspection failed"}
            </div>
          ) : !result ? null : (
            <div className="space-y-3" data-testid="inspect-result">
              <div className="text-xs text-[var(--text-muted)]">
                <span className="font-mono">{result.kind}</span>
                {result.took_ms !== undefined ? ` · ${result.took_ms} ms` : ""}
                {result.truncated ? " · list cut at the limit" : ""}
              </div>

              {!result.ok ? (
                <div className="rounded-lg border border-[var(--danger)]/40 bg-[var(--danger-soft)]/30 p-3 text-xs text-[var(--danger)]">
                  {result.error || "Host returned an error"}
                </div>
              ) : kind === "usage" ? (
                <UsageView data={result.data as UsageData} />
              ) : tableKind ? (
                <div className="space-y-2.5">
                  {tableKind === "process.list" &&
                    Array.isArray(result.data) &&
                    (result.data as Array<Record<string, unknown>>).some((r) => !r.user && !r.cmd) && (
                      <p className="m-0 text-xs text-[var(--text-muted)]">
                        Processes of other users show only pid and name because vgent runs as a non-root user.
                      </p>
                    )}

                  <div className="relative max-w-xs">
                    <Search className="h-3.5 w-3.5 text-[var(--text-muted)] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                    <Input
                      value={search}
                      onChange={(e) => setSearch(e.target.value)}
                      placeholder={`Filter ${Array.isArray(result.data) ? result.data.length : 0} rows...`}
                      className="pl-8 py-1 text-xs"
                    />
                  </div>

                  <div className="overflow-x-auto rounded-lg border border-[var(--border-default)]">
                    <table className="virca-table">
                      <thead>
                        <tr>
                          {TABLE_COLUMNS[tableKind].map((col) => (
                            <th
                              key={col}
                              className="cursor-pointer select-none hover:text-[var(--text-primary)]"
                              onClick={() => toggleSort(col)}
                            >
                              {col}
                              {sort?.key === col ? (sort.dir === "asc" ? " ▲" : " ▼") : ""}
                            </th>
                          ))}
                        </tr>
                      </thead>
                      <tbody>
                        {sortedRows.length === 0 ? (
                          <tr>
                            <td
                              colSpan={TABLE_COLUMNS[tableKind].length}
                              className="text-center text-xs text-[var(--text-muted)]"
                            >
                              No rows found.
                            </td>
                          </tr>
                        ) : (
                          sortedRows.map((row, rIdx) => (
                            <tr key={rIdx}>
                              {TABLE_COLUMNS[tableKind].map((col) => {
                                const text = formatCell(col, row[col]);
                                if (col === "cmd") {
                                  const isExpanded = expandedRow === rIdx;
                                  return (
                                    <td key={col} className="font-mono max-w-md">
                                      <button
                                        type="button"
                                        onClick={() => setExpandedRow(isExpanded ? null : rIdx)}
                                        className={cn(
                                          "text-left bg-transparent border-0 p-0 font-mono text-xs text-[var(--text-primary)] cursor-pointer w-full",
                                          isExpanded ? "whitespace-pre-wrap break-all" : "truncate block max-w-md",
                                        )}
                                        title="Click to toggle full command"
                                      >
                                        {text || "—"}
                                      </button>
                                    </td>
                                  );
                                }
                                return (
                                  <td
                                    key={col}
                                    className={cn(
                                      "whitespace-nowrap",
                                      col === "mount_point" || col === "mac" || col === "ips" ? "font-mono" : "",
                                    )}
                                  >
                                    {text}
                                  </td>
                                );
                              })}
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>
              ) : null}
            </div>
          )}
        </CardBody>
      </Card>
    </PageLayout>
  );
}

function UsageView({ data }: { data?: UsageData }) {
  if (!data) {
    return <p className="text-xs text-[var(--text-muted)] m-0">No usage metrics returned.</p>;
  }
  const load = data.load_avg || { "1m": 0, "5m": 0, "15m": 0 };
  const mem = data.memory || { used_kb: 0, total_kb: 0 };
  const swap = data.swap || { used_kb: 0, total_kb: 0 };
  const net = data.network || { rx_bytes_per_sec: 0, tx_bytes_per_sec: 0, interfaces: [] };

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="rounded-xl border border-[var(--border-default)] bg-[var(--bg-subtle)]/50 p-3.5">
          <div className="text-xs text-[var(--text-muted)]">CPU</div>
          <div className="mt-1 text-xl font-bold text-[var(--text-primary)]">
            {Number(data.cpu_pct || 0).toFixed(1)}%
          </div>
          <div className="mt-1 text-[11px] text-[var(--text-muted)]">
            {data.cores} cores · load {Number(load["1m"]).toFixed(2)} / {Number(load["5m"]).toFixed(2)} /{" "}
            {Number(load["15m"]).toFixed(2)}
          </div>
        </div>

        <div className="rounded-xl border border-[var(--border-default)] bg-[var(--bg-subtle)]/50 p-3.5">
          <div className="text-xs text-[var(--text-muted)]">Memory</div>
          <div className="mt-1 text-xl font-bold text-[var(--text-primary)]">{fmtPct(mem.used_kb, mem.total_kb)}</div>
          <div className="mt-1 text-[11px] text-[var(--text-muted)]">
            {fmtKb(mem.used_kb)} of {fmtKb(mem.total_kb)}
          </div>
        </div>

        <div className="rounded-xl border border-[var(--border-default)] bg-[var(--bg-subtle)]/50 p-3.5">
          <div className="text-xs text-[var(--text-muted)]">Swap</div>
          <div className="mt-1 text-xl font-bold text-[var(--text-primary)]">{fmtPct(swap.used_kb, swap.total_kb)}</div>
          <div className="mt-1 text-[11px] text-[var(--text-muted)]">
            {fmtKb(swap.used_kb)} of {fmtKb(swap.total_kb)}
          </div>
        </div>

        <div className="rounded-xl border border-[var(--border-default)] bg-[var(--bg-subtle)]/50 p-3.5">
          <div className="text-xs text-[var(--text-muted)]">Network</div>
          <div className="mt-1 text-xl font-bold text-[var(--text-primary)]">↓ {fmtRate(net.rx_bytes_per_sec)}</div>
          <div className="mt-1 text-[11px] text-[var(--text-muted)]">
            ↑ {fmtRate(net.tx_bytes_per_sec)} · {data.sample_sec}s sample
          </div>
        </div>
      </div>

      {net.interfaces && net.interfaces.length > 0 && (
        <div className="overflow-x-auto rounded-lg border border-[var(--border-default)]">
          <table className="virca-table">
            <thead>
              <tr>
                <th>Interface</th>
                <th>RX</th>
                <th>TX</th>
              </tr>
            </thead>
            <tbody>
              {net.interfaces.map((iface) => (
                <tr key={iface.name}>
                  <td className="font-mono font-medium">{iface.name}</td>
                  <td className="font-mono">{fmtRate(iface.rx_bytes_per_sec)}</td>
                  <td className="font-mono">{fmtRate(iface.tx_bytes_per_sec)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
