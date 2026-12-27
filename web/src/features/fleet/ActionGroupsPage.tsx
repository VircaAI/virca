// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Download, Pencil, Plus, Search, Trash2 } from "lucide-react";
import { uniqueTags } from "./tags";
import { useEffect, useMemo, useState } from "react";
import { api } from "../../api/client";
import { actionGroupsQueryOptions } from "../../api/queries";
import type { ActionGroupRecord } from "../../api/types";
import { PageLayout } from "../../components/layout/PageLayout";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../components/ui/Card";
import { ConfirmDialog, Dialog } from "../../components/ui/Dialog";
import { FieldError, Input, Label, Select, Textarea } from "../../components/ui/Input";
import { useToast } from "../../components/ui/Toast";
import type { RoutePageProps } from "../../router/routes";

interface UndeployPreviewFile {
  name: string;
  os: string;
  version: number;
  ok: boolean;
  used_by: string[];
}

interface UndeployResponse {
  group: string;
  dry_run: boolean;
  removed: number;
  files: UndeployPreviewFile[];
}

const OS_OPTIONS = ["linux", "darwin", "windows"] as const;

function suggestGroupName(tagsText: string, os: string): string {
  const parts = uniqueTags(tagsText.split(",")).map((x) => x.slice(x.indexOf("=") + 1));
  if (os) parts.push(os);
  return parts
    .map((x) =>
      x
        .toLowerCase()
        .replace(/[^a-z0-9_-]+/g, "-")
        .replace(/^-+|-+$/g, ""),
    )
    .filter(Boolean)
    .join("-")
    .slice(0, 64);
}

export function ActionGroupsPage({ me }: RoutePageProps) {
  const qc = useQueryClient();
  const toast = useToast();
  const canView = me.permissions.includes("view");
  const canManage = me.permissions.includes("group.manage");
  const canUndeploy = me.permissions.includes("function.undeploy");

  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState("");
  useEffect(() => {
    const timer = setTimeout(() => setFilter(search.trim().toLowerCase()), 250);
    return () => clearTimeout(timer);
  }, [search]);
  const [groupByKey, setGroupByKey] = useState("");
  const [pageStatus, setPageStatus] = useState<{ tone: "ok" | "error"; text: string } | null>(null);

  // Create / Edit modal state
  const [editorMode, setEditorMode] = useState<"create" | "edit" | null>(null);
  const [editingGroup, setEditingGroup] = useState<ActionGroupRecord | null>(null);
  const [formName, setFormName] = useState("");
  const [nameTouched, setNameTouched] = useState(false);
  const [formOs, setFormOs] = useState("linux");
  const [formTags, setFormTags] = useState("");
  const [formDesc, setFormDesc] = useState("");
  const [formBusy, setFormBusy] = useState(false);
  const [formErr, setFormErr] = useState<string | null>(null);

  // Delete confirm state
  const [deleteTarget, setDeleteTarget] = useState<ActionGroupRecord | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);

  // Group undeploy modal state
  const [undeployGroup, setUndeployGroup] = useState<string | null>(null);
  const [undeployLoading, setUndeployLoading] = useState(false);
  const [undeployFiles, setUndeployFiles] = useState<UndeployPreviewFile[]>([]);
  const [selectedFiles, setSelectedFiles] = useState<Set<string>>(new Set());
  const [forceUndeploy, setForceUndeploy] = useState(false);
  const [undeployBusy, setUndeployBusy] = useState(false);
  const [undeployErr, setUndeployErr] = useState<string | null>(null);

  const groupsQ = useQuery({
    ...actionGroupsQueryOptions,
    enabled: canView,
  });

  const groups = useMemo(
    () => (groupsQ.data?.groups ?? []).map((g) => ({ ...g, tags: uniqueTags(g.tags ?? []) })),
    [groupsQ.data],
  );

  const tagKeys = useMemo(
    () =>
      [
        ...new Set(groups.flatMap((g) => (g.tags || []).filter((t) => t.indexOf("=") > 0).map((t) => t.split("=")[0]))),
      ].sort(),
    [groups],
  );

  const effectiveGroupBy = tagKeys.includes(groupByKey) ? groupByKey : "";

  const filteredGroups = useMemo(() => {
    const q = filter;
    if (!q) return groups;
    return groups.filter((g) =>
      [g.name, g.os, g.description, ...(g.tags || []), ...(g.hosts || []).map((h) => h.hostname)]
        .join(" ")
        .toLowerCase()
        .includes(q),
    );
  }, [groups, filter]);

  const buckets = useMemo(() => {
    if (!effectiveGroupBy) return [{ label: "", items: filteredGroups }];
    const map = new Map<string, ActionGroupRecord[]>();
    for (const g of filteredGroups) {
      const values = new Set(
        g.tags.filter((t) => t.startsWith(`${effectiveGroupBy}=`)).map((t) => t.slice(effectiveGroupBy.length + 1)),
      );
      if (!values.size) values.add("(none)");
      for (const value of values) {
        const list = map.get(value) ?? [];
        list.push(g);
        map.set(value, list);
      }
    }
    return [...map.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([label, items]) => ({ label, items }));
  }, [filteredGroups, effectiveGroupBy]);

  async function refresh() {
    await qc.invalidateQueries({ queryKey: actionGroupsQueryOptions.queryKey });
  }

  function openCreateDialog() {
    setEditorMode("create");
    setEditingGroup(null);
    setFormOs("linux");
    setFormTags("");
    setFormDesc("");
    setFormName("linux");
    setNameTouched(false);
    setFormErr(null);
  }

  function openEditDialog(g: ActionGroupRecord) {
    setEditorMode("edit");
    setEditingGroup(g);
    setFormName(g.name);
    setNameTouched(true);
    setFormOs(g.os);
    setFormTags((g.tags || []).join(", "));
    setFormDesc(g.description || "");
    setFormErr(null);
  }

  async function saveGroup() {
    setFormBusy(true);
    setFormErr(null);
    const tags = uniqueTags(formTags.split(","));
    setPageStatus(null);
    try {
      if (editorMode === "create") {
        if (!/^[a-z0-9_-]{1,64}$/.test(formName.trim())) {
          setFormErr("Use 1–64 lowercase letters, digits, underscores or hyphens.");
          setFormBusy(false);
          return;
        }
        const { base } = await api.post<{ base?: { error?: string; state?: string; bundle?: string; next?: string } }>(
          "/api/action-groups",
          {
            name: formName.trim(),
            os: formOs,
            description: formDesc,
            tags,
          },
        );
        const created = `Created group ${formName.trim()}.`;
        if (base?.error) setPageStatus({ tone: "error", text: `${created} Base deployment failed. ${base.error}` });
        else if (base)
          setPageStatus({
            tone: "ok",
            text: `${created} Base · ${base.state || (base.bundle ? "Deployment requested for supervisor review." : "No deployment requested.")} ${base.next || ""}`,
          });
        else toast.push(created, "ok");
      } else if (editorMode === "edit" && editingGroup) {
        await api.put(`/api/action-groups/${encodeURIComponent(editingGroup.name)}`, {
          os: formOs || editingGroup.os,
          description: formDesc,
          tags,
        });
        toast.push(`Updated group ${editingGroup.name}`, "ok");
      }
      setEditorMode(null);
      setEditingGroup(null);
      await refresh();
    } catch (e) {
      setFormErr(e instanceof Error ? e.message : "Failed to save group");
    } finally {
      setFormBusy(false);
    }
  }

  async function confirmDeleteGroup() {
    if (!deleteTarget) return;
    setDeleteBusy(true);
    setPageStatus(null);
    try {
      await api.del(`/api/action-groups/${encodeURIComponent(deleteTarget.name)}`);
      toast.push(`Deleted group ${deleteTarget.name}`, "info");
      setDeleteTarget(null);
      await refresh();
    } catch (e) {
      setPageStatus({ tone: "error", text: e instanceof Error ? e.message : "Failed to delete group" });
      setDeleteTarget(null);
    } finally {
      setDeleteBusy(false);
    }
  }

  async function openUndeployModal(groupName: string) {
    setUndeployGroup(groupName);
    setUndeployLoading(true);
    setUndeployFiles([]);
    setSelectedFiles(new Set());
    setForceUndeploy(false);
    setUndeployErr(null);
    try {
      const pre = await api.post<UndeployResponse>(`/api/action-groups/${encodeURIComponent(groupName)}/undeploy`, {
        dry_run: true,
      });
      setUndeployFiles(pre.files || []);
    } catch (e) {
      setUndeployErr(e instanceof Error ? e.message : "Failed to inspect dependencies");
    } finally {
      setUndeployLoading(false);
    }
  }

  function toggleFile(name: string) {
    setSelectedFiles((prev) => {
      const next = new Set(prev);
      if (next.has(name)) next.delete(name);
      else next.add(name);
      return next;
    });
  }

  function toggleAllSafe(checked: boolean) {
    setSelectedFiles((prev) => {
      const next = new Set(prev);
      for (const f of undeployFiles) {
        if (f.ok || forceUndeploy) {
          if (checked) next.add(f.name);
          else next.delete(f.name);
        }
      }
      return next;
    });
  }

  function toggleForce(checked: boolean) {
    setForceUndeploy(checked);
    if (!checked) {
      setSelectedFiles((prev) => {
        const next = new Set(prev);
        for (const f of undeployFiles) {
          if (!f.ok) next.delete(f.name);
        }
        return next;
      });
    }
  }

  async function executeUndeploy() {
    if (!undeployGroup || selectedFiles.size === 0) return;
    setUndeployBusy(true);
    setUndeployErr(null);
    try {
      const names = [...selectedFiles];
      const out = await api.post<UndeployResponse>(`/api/action-groups/${encodeURIComponent(undeployGroup)}/undeploy`, {
        names,
        force: forceUndeploy,
      });
      const kept = forceUndeploy ? [] : (out.files || []).filter((f) => !f.ok);
      const msg =
        `Removed ${out.removed} file${out.removed === 1 ? "" : "s"} from ${undeployGroup}.` +
        (kept.length > 0 ? ` Kept (imported by ActionBooks): ${kept.map((f) => f.name).join(", ")}.` : "");
      setPageStatus({ tone: "ok", text: msg });
      toast.push(msg, "ok");
      setUndeployGroup(null);
      await refresh();
    } catch (e) {
      setUndeployErr(e instanceof Error ? e.message : "Undeploy failed");
    } finally {
      setUndeployBusy(false);
    }
  }

  if (!canView) {
    return (
      <PageLayout archetype="fluid">
        <EmptyState
          title="No access to Action Groups"
          description="Your current roles do not include the view permission."
        />
      </PageLayout>
    );
  }

  const osLockedInEdit = Boolean(
    editorMode === "edit" && editingGroup && (editingGroup.hosts.length > 0 || editingGroup.functions.length > 0),
  );
  const safeCount = undeployFiles.filter((f) => f.ok).length;
  const usedCount = undeployFiles.length - safeCount;

  return (
    <PageLayout archetype="fluid" className="space-y-4" data-testid="action-groups-page">
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Action Groups</CardTitle>
            <p className="mt-1 mb-0 text-xs text-[var(--text-muted)]">
              Hosts belong to one OS-locked group. Function files deploy per group; organize groups with{" "}
              <span className="font-mono">key=value</span> tags.
            </p>
          </div>
          {canManage && (
            <Button variant="primary" size="sm" onClick={openCreateDialog} data-testid="new-group-btn">
              <Plus className="h-3.5 w-3.5" />
              New group
            </Button>
          )}
        </CardHeader>

        <CardBody className="space-y-3">
          <div className="flex flex-wrap items-center gap-3">
            <div className="relative w-72">
              <Search className="h-3.5 w-3.5 text-[var(--text-muted)] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <Input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter by name, tag, host, or description"
                className="pl-8 py-1 text-xs"
                aria-label="Filter action groups"
              />
            </div>

            {tagKeys.length > 0 && (
              <div className="flex items-center gap-2 text-xs">
                <Label htmlFor="group-by-select" className="mb-0 whitespace-nowrap">
                  Group by
                </Label>
                <Select
                  id="group-by-select"
                  value={effectiveGroupBy}
                  onChange={(e) => setGroupByKey(e.target.value)}
                  className="w-40 py-1 text-xs"
                >
                  <option value="">(none)</option>
                  {tagKeys.map((k) => (
                    <option key={k} value={k}>
                      {k}
                    </option>
                  ))}
                </Select>
              </div>
            )}
          </div>

          {pageStatus && (
            <div
              className={
                pageStatus.tone === "error"
                  ? "rounded-lg border border-[var(--danger)]/40 bg-[var(--danger-soft)]/30 px-3 py-2 text-xs text-[var(--danger)]"
                  : "rounded-lg border border-[var(--ok)]/40 bg-[var(--ok-soft)]/30 px-3 py-2 text-xs text-[var(--ok)]"
              }
            >
              {pageStatus.text}
            </div>
          )}

          {groupsQ.isLoading ? (
            <div className="space-y-2">
              {[0, 1, 2].map((i) => (
                <Skeleton key={i} className="h-14 w-full rounded-lg" />
              ))}
            </div>
          ) : groupsQ.isError ? (
            <EmptyState
              title="Could not load action groups"
              description={groupsQ.error instanceof Error ? groupsQ.error.message : "Unknown error"}
              action={<Button onClick={() => void groupsQ.refetch()}>Retry</Button>}
            />
          ) : filteredGroups.length === 0 ? (
            <EmptyState
              title="No groups."
              description={
                groups.length === 0 ? "Create a group for one OS and business purpose." : "No groups match your filter."
              }
            />
          ) : (
            <div className="overflow-x-auto rounded-lg border border-[var(--border-default)]">
              <table className="virca-table">
                <thead>
                  <tr>
                    <th>Group</th>
                    <th>OS</th>
                    <th>Tags</th>
                    <th>Hosts</th>
                    <th>Deployed Functions</th>
                    <th className="text-right">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {buckets.map((bucket) => (
                    <BucketRows
                      key={bucket.label || "_all"}
                      groupByKey={effectiveGroupBy}
                      bucketLabel={bucket.label}
                      items={bucket.items}
                      canManage={canManage}
                      canUndeploy={canUndeploy}
                      onEdit={openEditDialog}
                      onDelete={setDeleteTarget}
                      onUndeploy={(name) => void openUndeployModal(name)}
                    />
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardBody>
      </Card>

      {/* Create / Edit Group Dialog */}
      <Dialog
        open={editorMode !== null}
        onOpenChange={(open) => {
          if (!open) {
            setEditorMode(null);
            setEditingGroup(null);
          }
        }}
        title={editorMode === "create" ? "New Action Group" : `Edit ${editingGroup?.name ?? ""}`}
        description={
          osLockedInEdit
            ? "OS is locked while the group has hosts or deployed function files."
            : "Use one OS and business purpose per group, such as order-api-linux. With function.write, creation requests base OS checks. Add library add-ons for software after inspection."
        }
        footer={
          <>
            <Button
              variant="secondary"
              onClick={() => {
                setEditorMode(null);
                setEditingGroup(null);
              }}
              disabled={formBusy}
            >
              Cancel
            </Button>
            <Button variant="primary" onClick={() => void saveGroup()} disabled={formBusy}>
              {formBusy ? "Saving..." : editorMode === "create" ? "Create" : "Save"}
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <div>
            <Label htmlFor="ag-tags">Tags (comma separated, e.g. env=prod, team=order)</Label>
            <Input
              id="ag-tags"
              value={formTags}
              onChange={(e) => {
                const v = e.target.value;
                setFormTags(v);
                if (editorMode === "create" && !nameTouched) {
                  setFormName(suggestGroupName(v, formOs));
                }
              }}
              placeholder="env=prod, tech=mysql"
            />
          </div>

          {editorMode === "create" && (
            <div>
              <Label htmlFor="ag-name">Name</Label>
              <Input
                id="ag-name"
                value={formName}
                onChange={(e) => {
                  setFormName(e.target.value);
                  setNameTouched(e.target.value.trim() !== "");
                }}
                placeholder="db-prod-linux"
              />
              <p className="mt-1 mb-0 text-[11px] text-[var(--text-muted)]">
                Lowercase letters, digits, underscores, and hyphens (1-64 chars).
              </p>
            </div>
          )}

          <div>
            <Label htmlFor="ag-os">OS</Label>
            <Select
              id="ag-os"
              value={formOs}
              disabled={osLockedInEdit}
              onChange={(e) => {
                const v = e.target.value;
                setFormOs(v);
                if (editorMode === "create" && !nameTouched) {
                  setFormName(suggestGroupName(formTags, v));
                }
              }}
            >
              {OS_OPTIONS.map((o) => (
                <option key={o} value={o}>
                  {o}
                </option>
              ))}
            </Select>
            {osLockedInEdit && (
              <p className="mt-1 mb-0 text-[11px] text-[var(--warn)]" data-testid="os-locked-hint">
                OS cannot change while hosts or deployed function files remain in this group.
              </p>
            )}
          </div>

          <div>
            <Label htmlFor="ag-desc">Description</Label>
            <Textarea
              id="ag-desc"
              rows={3}
              value={formDesc}
              onChange={(e) => setFormDesc(e.target.value)}
              placeholder="What runs here, who owns it, anything to be careful about"
            />
          </div>

          <FieldError message={formErr} />
        </div>
      </Dialog>

      {/* Delete Group Confirm Dialog */}
      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
        title={`Delete group ${deleteTarget?.name ?? ""}?`}
        description={`Only empty groups without hosts or deployed functions can be deleted.${
          (deleteTarget?.role_limits ?? []).length > 0
            ? ` The role levels set for it (${(deleteTarget?.role_limits ?? []).map((l) => l.role).join(", ")}) are deleted with it.`
            : ""
        }`}
        confirmLabel="Delete"
        confirmVariant="danger"
        busy={deleteBusy}
        onConfirm={confirmDeleteGroup}
      />

      {/* Group Undeploy Dialog with Dependency Pre-Check */}
      <Dialog
        open={Boolean(undeployGroup)}
        onOpenChange={(open) => {
          if (!open) setUndeployGroup(null);
        }}
        title={`Undeploy from ${undeployGroup ?? ""}`}
        description={`Every host in ${undeployGroup ?? ""} loses the selected files at the next sync. Files still imported by ActionBooks are locked unless explicitly unlocked.`}
        footer={
          <>
            <Button variant="secondary" onClick={() => setUndeployGroup(null)} disabled={undeployBusy}>
              Cancel
            </Button>
            <Button
              variant="danger"
              onClick={() => void executeUndeploy()}
              disabled={undeployBusy || undeployLoading || selectedFiles.size === 0}
              data-testid="confirm-undeploy-btn"
            >
              {undeployBusy ? "Undeploying..." : `Undeploy (${selectedFiles.size})`}
            </Button>
          </>
        }
      >
        <div className="space-y-3" data-testid="undeploy-dialog-body">
          {undeployLoading ? (
            <div className="space-y-2">
              <Skeleton className="h-8 w-full rounded-md" />
              <Skeleton className="h-8 w-full rounded-md" />
            </div>
          ) : (
            <>
              {safeCount > 0 ? (
                <label className="flex items-center gap-2 border-b border-[var(--border-default)] pb-2 text-xs font-semibold text-[var(--text-primary)] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={
                      undeployFiles.filter((f) => f.ok || forceUndeploy).length > 0 &&
                      undeployFiles.filter((f) => f.ok || forceUndeploy).every((f) => selectedFiles.has(f.name))
                    }
                    onChange={(e) => toggleAllSafe(e.target.checked)}
                  />
                  <span>All that can be removed ({safeCount})</span>
                </label>
              ) : (
                <p className="m-0 text-xs text-[var(--text-muted)]">
                  Every deployed file in this group is currently imported by an ActionBook.
                </p>
              )}

              <div className="space-y-1.5 max-h-60 overflow-y-auto">
                {undeployFiles.map((f) => {
                  const locked = !f.ok && !forceUndeploy;
                  return (
                    <label key={f.name} className="flex items-baseline gap-2 py-1 text-xs cursor-pointer">
                      <input
                        type="checkbox"
                        checked={selectedFiles.has(f.name)}
                        disabled={locked}
                        onChange={() => toggleFile(f.name)}
                        aria-label={`Select ${f.name}`}
                      />
                      <span className="font-mono font-medium text-[var(--text-primary)]">{f.name}</span>
                      <span className="text-[var(--text-muted)]">v{f.version}</span>
                      {!f.ok && (
                        <span className="text-[var(--warn)]" data-testid={`dep-warning-${f.name}`}>
                          · imported by {f.used_by.join(", ")}
                        </span>
                      )}
                    </label>
                  );
                })}
              </div>

              {usedCount > 0 && (
                <div
                  className="rounded-lg border border-[var(--warn)]/60 bg-[var(--warn-soft)]/50 p-3 text-xs space-y-1.5"
                  data-testid="undeploy-dependency-warning"
                >
                  <div className="flex items-center gap-1.5 font-semibold text-[var(--warn)]">
                    <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                    <span>
                      {usedCount} file{usedCount === 1 ? " is" : "s are"} imported by ActionBooks
                    </span>
                  </div>
                  <label className="flex items-start gap-2 cursor-pointer text-[var(--text-primary)]">
                    <input
                      type="checkbox"
                      checked={forceUndeploy}
                      onChange={(e) => toggleForce(e.target.checked)}
                      data-testid="undeploy-force-checkbox"
                    />
                    <span>
                      Also allow files host books import ({usedCount}): those books will fail on {undeployGroup} hosts
                      until the files are deployed again.
                    </span>
                  </label>
                </div>
              )}

              <FieldError message={undeployErr} />
            </>
          )}
        </div>
      </Dialog>
    </PageLayout>
  );
}

function BucketRows({
  groupByKey,
  bucketLabel,
  items,
  canManage,
  canUndeploy,
  onEdit,
  onDelete,
  onUndeploy,
}: {
  groupByKey: string;
  bucketLabel: string;
  items: ActionGroupRecord[];
  canManage: boolean;
  canUndeploy: boolean;
  onEdit: (g: ActionGroupRecord) => void;
  onDelete: (g: ActionGroupRecord) => void;
  onUndeploy: (name: string) => void;
}) {
  const totalHosts = items.reduce((acc, g) => acc + (g.hosts?.length ?? 0), 0);

  return (
    <>
      {groupByKey && (
        <tr>
          <th colSpan={6} className="bg-[var(--bg-subtle)] text-xs font-semibold">
            {groupByKey} = {bucketLabel} · {items.length} group{items.length === 1 ? "" : "s"} · {totalHosts} host
            {totalHosts === 1 ? "" : "s"}
          </th>
        </tr>
      )}
      {items.map((g) => {
        const lines = (g.description || "").split("\n");
        const firstLine = lines[0] || "";
        const rest = lines.slice(1).join("\n").trim();
        const isEmpty = g.hosts.length === 0 && g.functions.length === 0;

        return (
          <tr key={g.name} data-testid={`group-row-${g.name}`}>
            <td>
              <div className="font-semibold text-xs text-[var(--text-primary)]">{g.name}</div>
              {firstLine && <div className="text-[11px] text-[var(--text-muted)]">{firstLine}</div>}
              {rest && (
                <details className="mt-0.5">
                  <summary className="cursor-pointer text-[11px] text-[var(--text-muted)]">more</summary>
                  <p className="mt-1 mb-0 whitespace-pre-wrap text-xs text-[var(--text-secondary)]">{rest}</p>
                </details>
              )}
              {(g.role_limits ?? []).length > 0 && (
                <div className="mt-0.5 text-[11px] text-[var(--text-muted)]" data-testid={`group-levels-${g.name}`}>
                  Role levels here:{" "}
                  {(g.role_limits ?? []).map((l) => `${l.role} ${l.level || "none"}`).join(", ")} ·{" "}
                  <a className="text-[var(--accent)] hover:underline" href="#roles">
                    Roles
                  </a>
                </div>
              )}
            </td>
            <td>
              <Badge tone="neutral" className="font-mono">
                {g.os}
              </Badge>
            </td>
            <td>
              {g.tags.length > 0 ? (
                <div className="flex flex-wrap gap-1">
                  {g.tags.map((tag) => (
                    <Badge key={tag} tone="neutral" className="text-[10px]">
                      {tag}
                    </Badge>
                  ))}
                </div>
              ) : (
                <span className="text-xs text-[var(--text-muted)]">—</span>
              )}
            </td>
            <td>
              {g.hosts.length > 0 ? (
                <div className="space-y-1 text-xs">
                  {g.hosts.map((h) => (
                    <div key={h.id} className="flex items-center gap-1.5 flex-wrap">
                      <span className="font-mono text-xs">{h.hostname}</span>
                      {h.os_mismatch && <Badge tone="danger">OS mismatch</Badge>}
                      {h.lib_state && h.lib_state !== "ok" && <Badge tone="warn">{h.lib_state}</Badge>}
                    </div>
                  ))}
                </div>
              ) : (
                <span className="text-xs text-[var(--text-muted)]">—</span>
              )}
            </td>
            <td>
              {g.functions.length > 0 ? (
                <div className="space-y-1.5">
                  <details>
                    <summary className="cursor-pointer text-xs text-[var(--text-primary)]">
                      {g.functions.length} file{g.functions.length === 1 ? "" : "s"}
                    </summary>
                    <div className="mt-1 flex flex-wrap gap-1">
                      {g.functions.map((fn) => (
                        <Badge key={`${fn.name}-${fn.version}`} tone="neutral" className="font-mono text-[10px]">
                          {fn.name} v{fn.version}
                        </Badge>
                      ))}
                    </div>
                  </details>
                  {canUndeploy && (
                    <Button
                      size="sm"
                      variant="secondary"
                      data-testid={`undeploy-group-${g.name}`}
                      onClick={() => onUndeploy(g.name)}
                    >
                      <Download className="h-3 w-3" />
                      Undeploy…
                    </Button>
                  )}
                </div>
              ) : (
                <span className="text-xs text-[var(--text-muted)]">—</span>
              )}
            </td>
            <td className="text-right whitespace-nowrap">
              {canManage && (
                <div className="inline-flex items-center gap-1">
                  <Button
                    size="sm"
                    variant="ghost"
                    title="Edit group"
                    aria-label={`Edit ${g.name}`}
                    onClick={() => onEdit(g)}
                  >
                    <Pencil className="h-3.5 w-3.5" />
                  </Button>
                  {isEmpty && (
                    <Button
                      size="sm"
                      variant="ghost"
                      title="Delete group"
                      aria-label={`Delete ${g.name}`}
                      onClick={() => onDelete(g)}
                    >
                      <Trash2 className="h-3.5 w-3.5 text-[var(--danger)]" />
                    </Button>
                  )}
                </div>
              )}
            </td>
          </tr>
        );
      })}
    </>
  );
}
