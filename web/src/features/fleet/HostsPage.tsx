// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, Check, Pencil, Search, Trash2, X } from "lucide-react";
import { useMemo, useState } from "react";
import { api } from "../../api/client";
import { actionGroupsQueryOptions, hostsQueryOptions } from "../../api/queries";
import { PageLayout } from "../../components/layout/PageLayout";
import { Badge, StatePill } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../components/ui/Card";
import { ConfirmDialog, Dialog } from "../../components/ui/Dialog";
import { FieldError, Input, Label, Select } from "../../components/ui/Input";
import { useToast } from "../../components/ui/Toast";
import { ago } from "../../lib/format";
import { navigate } from "../../router/hashRouter";
import type { RoutePageProps } from "../../router/routes";
import { HostInspectPage } from "./HostInspectPage";

import type { HostViewRecord } from "../../api/types";
export type { HostViewRecord } from "../../api/types";
import { uniqueTags } from "./tags";

interface ActionGroupOption {
  name: string;
  os: string;
  description: string;
}

function normalizeHostOs(osType: string): string {
  return osType === "macos" ? "darwin" : osType;
}

function formatCpuPct(cpuSec: number, cores: number): string {
  if (!cores) return "—";
  const pct = (cpuSec / cores) * 100;
  if (pct > 0 && pct < 0.01) return "<0.01%";
  return `${pct.toFixed(pct > 0 && pct < 1 ? 2 : 1)}%`;
}

function LibStateBadge({ state }: { state?: string }) {
  if (!state) return <span className="text-xs text-[var(--text-muted)]">—</span>;
  const tone =
    state === "ok"
      ? "ok"
      : state === "syncing"
        ? "accent"
        : state === "mismatch" || state === "invalid"
          ? "warn"
          : "danger";
  return <Badge tone={tone}>{state}</Badge>;
}

export function HostsPage({ me, route }: RoutePageProps) {
  // Handle #hosts/inspect/:id directly under the hosts route.
  if (route.segments[0] === "inspect" && route.segments[1]) {
    return <HostInspectPage me={me} route={route} hostId={route.segments[1]} />;
  }

  return <HostsTableView me={me} />;
}

function HostsTableView({ me }: { me: RoutePageProps["me"] }) {
  const qc = useQueryClient();
  const toast = useToast();
  const canView = me.permissions.includes("view");
  const canAccept = me.permissions.includes("host.accept");
  const canRemove = me.permissions.includes("host.remove");
  const canTags = me.permissions.includes("host.tags");
  const canMove = me.permissions.includes("host.move");
  const canInspect = me.permissions.includes("host.inspect");

  const [search, setSearch] = useState("");
  const [pageError, setPageError] = useState<string | null>(null);
  const [busyHostId, setBusyHostId] = useState<string | null>(null);

  // Config modal state
  const [editingHost, setEditingHost] = useState<HostViewRecord | null>(null);
  const [editGroup, setEditGroup] = useState("");
  const [editTags, setEditTags] = useState("");
  const [editHb, setEditHb] = useState("");
  const [editGroups, setEditGroups] = useState<ActionGroupOption[]>([]);
  const [editBusy, setEditBusy] = useState(false);
  const [editErr, setEditErr] = useState<string | null>(null);

  // Remove inactive modal state
  const [removeInactiveOpen, setRemoveInactiveOpen] = useState(false);
  const [removeInactiveBusy, setRemoveInactiveBusy] = useState(false);

  const hostsQ = useQuery({
    ...hostsQueryOptions,
    enabled: canView,
    refetchInterval: 5_000,
  });

  const hosts = hostsQ.data ?? [];
  const activeCount = useMemo(() => hosts.filter((h) => h.active && h.state === "accepted").length, [hosts]);
  const inactiveHosts = useMemo(() => hosts.filter((h) => !h.active && !h.connected), [hosts]);

  const filteredHosts = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return hosts;
    return hosts.filter((h) =>
      [h.hostname, h.virca_id, h.action_group, h.os_type, h.os_name, h.state, ...(h.tags || [])]
        .join(" ")
        .toLowerCase()
        .includes(q),
    );
  }, [hosts, search]);

  async function refresh() {
    await Promise.all([
      qc.invalidateQueries({ queryKey: hostsQueryOptions.queryKey }),
      qc.invalidateQueries({ queryKey: ["overview"] }),
      qc.invalidateQueries({ queryKey: ["overview-hosts"] }),
    ]);
  }

  async function handleAcceptOrReject(id: string, action: "accept" | "reject") {
    setBusyHostId(id);
    setPageError(null);
    try {
      await api.post(`/api/hosts/${encodeURIComponent(id)}/${action}`);
      toast.push(action === "accept" ? "Host accepted" : "Host rejected", action === "accept" ? "ok" : "info");
      await refresh();
    } catch (e) {
      setPageError(e instanceof Error ? e.message : `Failed to ${action} host`);
    } finally {
      setBusyHostId(null);
    }
  }

  async function handleRemoveHost(id: string, hostname: string) {
    setBusyHostId(id);
    setPageError(null);
    try {
      await api.del(`/api/hosts/${encodeURIComponent(id)}`);
      toast.push(`Removed ${hostname}`, "info");
      await refresh();
    } catch (e) {
      setPageError(e instanceof Error ? e.message : "Failed to remove host");
    } finally {
      setBusyHostId(null);
    }
  }

  async function handleRemoveInactive() {
    setRemoveInactiveBusy(true);
    setPageError(null);
    try {
      const res = await api.post<{ removed: number; hostnames: string[] }>("/api/hosts/remove-inactive");
      setRemoveInactiveOpen(false);
      toast.push(`Removed ${res.removed} inactive host${res.removed === 1 ? "" : "s"}`, "ok");
      await refresh();
    } catch (e) {
      setPageError(e instanceof Error ? e.message : "Failed to remove inactive hosts");
    } finally {
      setRemoveInactiveBusy(false);
    }
  }

  async function openConfigModal(h: HostViewRecord) {
    setEditingHost(h);
    setEditGroup(h.action_group);
    setEditTags(uniqueTags(h.tags ?? []).join(", "));
    setEditHb(h.hb_target_sec ? String(h.hb_target_sec) : "");
    setEditErr(null);
    setEditGroups([]);

    if (canMove) {
      try {
        const res = await qc.fetchQuery(actionGroupsQueryOptions);
        const hostOs = normalizeHostOs(h.os_type);
        setEditGroups((res.groups || []).filter((g) => g.os === hostOs));
      } catch (e) {
        setEditErr(e instanceof Error ? e.message : "Failed to load action groups");
      }
    }
  }

  async function saveHostConfig() {
    if (!editingHost) return;
    setEditBusy(true);
    setEditErr(null);
    try {
      await api.put(`/api/hosts/${encodeURIComponent(editingHost.virca_id)}/config`, {
        action_group: canMove && editGroup ? editGroup : editingHost.action_group,
        tags: uniqueTags(editTags.split(",")),
        heartbeat_interval: Number(editHb || 0),
      });
      toast.push(`Updated ${editingHost.hostname}`, "ok");
      setEditingHost(null);
      await refresh();
    } catch (e) {
      setEditErr(e instanceof Error ? e.message : "Failed to update host config");
    } finally {
      setEditBusy(false);
    }
  }

  if (!canView) {
    return (
      <PageLayout archetype="fluid"><EmptyState title="No access to Hosts" description="Your current roles do not include the view permission." /></PageLayout>
    );
  }

  return (
    <PageLayout archetype="fluid" className="space-y-4" data-testid="hosts-page">
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center gap-3">
            <CardTitle>Hosts</CardTitle>
            <span className="text-xs text-[var(--text-muted)]" data-testid="hosts-summary">
              {hosts.length} host{hosts.length === 1 ? "" : "s"} · {activeCount} active
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative w-52">
              <Search className="h-3.5 w-3.5 text-[var(--text-muted)] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <Input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter hosts..."
                className="pl-8 py-1 text-xs"
                aria-label="Filter hosts"
              />
            </div>

            {canRemove && inactiveHosts.length > 0 && (
              <Button
                size="sm"
                variant="secondary"
                data-testid="remove-inactive-btn"
                onClick={() => setRemoveInactiveOpen(true)}
              >
                <Trash2 className="h-3.5 w-3.5" />
                Remove inactive ({inactiveHosts.length})
              </Button>
            )}
          </div>
        </CardHeader>

        <CardBody className="p-0">
          {hostsQ.isLoading ? (
            <div className="p-4 space-y-2">
              {[0, 1, 2].map((i) => (
                <Skeleton key={i} className="h-12 w-full rounded-lg" />
              ))}
            </div>
          ) : hostsQ.isError ? (
            <div className="p-6">
              <EmptyState
                title="Could not load hosts"
                description={hostsQ.error instanceof Error ? hostsQ.error.message : "Unknown error"}
                action={<Button onClick={() => void hostsQ.refetch()}>Retry</Button>}
              />
            </div>
          ) : filteredHosts.length === 0 ? (
            <div className="p-6 text-center text-xs text-[var(--text-muted)]">
              {hosts.length === 0
                ? "No hosts yet. Install vgent on a server and connect it to this vserv instance."
                : "No hosts match your filter."}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="virca-table">
                <thead>
                  <tr>
                    <th>Host</th>
                    <th>Status</th>
                    <th>OS</th>
                    <th title="OS user vgent runs as">User</th>
                    <th>Group / Tags</th>
                    <th className="text-right">Sys CPU</th>
                    <th className="text-right">vgent CPU</th>
                    <th>Lib State</th>
                    <th>Last Seen</th>
                    <th>Version</th>
                    <th className="text-right">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredHosts.map((h) => {
                    const busy = busyHostId === h.virca_id;
                    return (
                      <tr key={h.virca_id} data-testid={`host-row-${h.virca_id}`}>
                        <td>
                          <div className="font-semibold text-xs text-[var(--text-primary)]">{h.hostname}</div>
                          <div className="font-mono text-[11px] text-[var(--text-muted)]">{h.virca_id}</div>
                        </td>
                        <td title={`Last seen ${ago(h.last_seen_ms)}`}>
                          <div className="flex flex-wrap items-center gap-1">
                            {h.state === "pending" ? (
                              <>
                                <Badge tone="warn">waiting for accept</Badge>
                                {!h.active && <Badge tone="danger">offline</Badge>}
                              </>
                            ) : h.state === "rejected" ? (
                              <StatePill state="rejected" />
                            ) : h.active ? (
                              <StatePill state="active" />
                            ) : (
                              <StatePill state="inactive" />
                            )}
                            {!h.config_synced && <Badge tone="warn">sync pending</Badge>}
                          </div>
                        </td>
                        <td>
                          <div className="text-xs text-[var(--text-primary)]">
                            {h.os_name} {h.os_version}
                          </div>
                          <div className="text-[11px] text-[var(--text-muted)]">
                            {h.os_type}/{h.os_arch} · {h.cores} cores
                          </div>
                        </td>
                        <td className="font-mono">{h.run_user || ""}</td>
                        <td>
                          <div className="text-xs font-medium text-[var(--text-primary)]">{h.action_group || "—"}</div>
                          {h.tags && h.tags.length > 0 && (
                            <div className="mt-1 flex flex-wrap gap-1">
                              {uniqueTags(h.tags).map((tag) => (
                                <Badge key={tag} tone="neutral" className="text-[10px]">
                                  {tag}
                                </Badge>
                              ))}
                            </div>
                          )}
                        </td>
                        <td className="text-right font-mono">{formatCpuPct(h.system_cpu, h.cores)}</td>
                        <td className="text-right font-mono">{formatCpuPct(h.self_cpu, h.cores)}</td>
                        <td>
                          <LibStateBadge state={h.lib_state} />
                        </td>
                        <td className="text-xs text-[var(--text-muted)] whitespace-nowrap">{ago(h.last_seen_ms)}</td>
                        <td className="font-mono text-[var(--text-secondary)]">{h.version || "—"}</td>
                        <td className="text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1">
                            {h.state === "pending" && canAccept && (
                              <>
                                <Button
                                  size="sm"
                                  variant="primary"
                                  disabled={busy}
                                  onClick={() => void handleAcceptOrReject(h.virca_id, "accept")}
                                >
                                  <Check className="h-3.5 w-3.5" />
                                  Accept
                                </Button>
                                <Button
                                  size="sm"
                                  variant="secondary"
                                  disabled={busy}
                                  onClick={() => void handleAcceptOrReject(h.virca_id, "reject")}
                                >
                                  <X className="h-3.5 w-3.5" />
                                  Reject
                                </Button>
                              </>
                            )}
                            {h.state === "accepted" && canTags && (
                              <Button
                                size="sm"
                                variant="ghost"
                                title="Edit group, tags and heartbeat"
                                aria-label={`Edit ${h.hostname}`}
                                onClick={() => void openConfigModal(h)}
                              >
                                <Pencil className="h-3.5 w-3.5" />
                              </Button>
                            )}
                            {h.state === "accepted" && h.connected && canInspect && (
                              <Button
                                size="sm"
                                variant="ghost"
                                title="Inspect host"
                                aria-label={`Inspect ${h.hostname}`}
                                onClick={() => navigate(`#hosts/inspect/${encodeURIComponent(h.virca_id)}`)}
                              >
                                <Activity className="h-3.5 w-3.5" />
                              </Button>
                            )}
                            {!h.active && !h.connected && canRemove && (
                              <Button
                                size="sm"
                                variant="ghost"
                                title="Remove host"
                                aria-label={`Remove ${h.hostname}`}
                                disabled={busy}
                                onClick={() => void handleRemoveHost(h.virca_id, h.hostname)}
                              >
                                <Trash2 className="h-3.5 w-3.5 text-[var(--danger)]" />
                              </Button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          {pageError && (
            <div className="px-4 py-2 border-t border-[var(--border-default)]">
              <FieldError message={pageError} />
            </div>
          )}
        </CardBody>
      </Card>

      {/* Edit Host Config Dialog */}
      <Dialog
        open={Boolean(editingHost)}
        onOpenChange={(open) => {
          if (!open) setEditingHost(null);
        }}
        title={editingHost ? `Edit ${editingHost.hostname}` : "Edit host"}
        description="Update host action group, tags, and heartbeat interval."
        footer={
          <>
            <Button variant="secondary" onClick={() => setEditingHost(null)} disabled={editBusy}>
              Cancel
            </Button>
            <Button variant="primary" onClick={() => void saveHostConfig()} disabled={editBusy}>
              {editBusy ? "Saving..." : "Save"}
            </Button>
          </>
        }
      >
        {editingHost && (
          <div className="space-y-3">
            <div>
              <Label htmlFor="host-edit-group">Action group</Label>
              {canMove && editGroups.length > 0 ? (
                <>
                  <Select id="host-edit-group" value={editGroup} onChange={(e) => setEditGroup(e.target.value)}>
                    {!editGroups.some((g) => g.name === editingHost.action_group) && editingHost.action_group && (
                      <option value={editingHost.action_group}>{editingHost.action_group}</option>
                    )}
                    {editGroups.map((g) => (
                      <option key={g.name} value={g.name}>
                        {g.name}
                        {g.description ? ` · ${g.description.split("\n")[0].slice(0, 60)}` : ""}
                      </option>
                    ))}
                  </Select>
                  <p className="mt-1 text-[11px] text-[var(--text-muted)] m-0">
                    Only {normalizeHostOs(editingHost.os_type)} groups are listed. Moving drops existing function files
                    and syncs the new group.
                  </p>
                </>
              ) : (
                <Input id="host-edit-group" value={editingHost.action_group || "(none)"} disabled />
              )}
            </div>

            <div>
              <Label htmlFor="host-edit-tags">Tags (comma separated, e.g. env=prod, team=order)</Label>
              <Input
                id="host-edit-tags"
                value={editTags}
                onChange={(e) => setEditTags(e.target.value)}
                placeholder="env=prod, team=order"
              />
            </div>

            <div>
              <Label htmlFor="host-edit-hb">Heartbeat interval (seconds)</Label>
              <Input
                id="host-edit-hb"
                type="number"
                min={0}
                max={3600}
                value={editHb}
                onChange={(e) => setEditHb(e.target.value)}
                placeholder={`vgent.conf (now ${editingHost.hb_interval_sec}s)`}
              />
              <p className="mt-1 text-[11px] text-[var(--text-muted)] m-0">
                Set 0 or leave blank to let vgent keep its configured interval.
              </p>
            </div>

            <FieldError message={editErr} />
          </div>
        )}
      </Dialog>

      {/* Remove Inactive Hosts Confirm Dialog */}
      <ConfirmDialog
        open={removeInactiveOpen}
        onOpenChange={setRemoveInactiveOpen}
        title={`Remove ${inactiveHosts.length} inactive host${inactiveHosts.length === 1 ? "" : "s"}?`}
        description="They leave the host list while run history stays. A removed vgent that reconnects later registers as pending."
        confirmLabel="Remove"
        confirmVariant="danger"
        busy={removeInactiveBusy}
        onConfirm={handleRemoveInactive}
      >
        <ul className="m-0 pl-4 space-y-1 text-xs text-[var(--text-secondary)]">
          {inactiveHosts.map((h) => (
            <li key={h.virca_id}>
              <strong className="text-[var(--text-primary)]">{h.hostname}</strong>{" "}
              <span className="font-mono text-[var(--text-muted)]">{h.virca_id.slice(0, 8)}</span> · last seen{" "}
              {ago(h.last_seen_ms)}
            </li>
          ))}
        </ul>
      </ConfirmDialog>
    </PageLayout>
  );
}
