// SPDX-License-Identifier: AGPL-3.0-only

import { PageLayout } from "../../../components/layout/PageLayout";
import type { RoutePageProps } from "../../../router/routes";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Pencil, Plus, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import { api } from "../../../api/client";
import type { MeResponse } from "../../../api/types";
import { Badge, SeverityPill } from "../../../components/ui/Badge";
import { Button } from "../../../components/ui/Button";
import { Switch } from "../../../components/ui/Switch";
import { Card, CardBody, CardHeader, CardTitle, Skeleton } from "../../../components/ui/Card";
import { ConfirmDialog, Dialog } from "../../../components/ui/Dialog";
import { FieldError, Input, Label, Select } from "../../../components/ui/Input";
import { useToast } from "../../../components/ui/Toast";
import { navigate } from "../../../router/hashRouter";
import {
  SEVS,
  type GroupLevel,
  type PermissionDef,
  type RoleDef,
  type RolesResponse,
} from "../../users/ApproverDialog";

/** A ms timestamp as a datetime-local input value (local time). */
function toLocalInput(ms: number): string {
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function RolesPage({ me }: { me: MeResponse }) {
  const qc = useQueryClient();
  const toast = useToast();
  const canEdit = me.permissions.includes("roles.manage");

  const [dialogOpen, setDialogOpen] = useState(false);
  const [editingRole, setEditingRole] = useState<RoleDef | null>(null);
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [runMax, setRunMax] = useState("");
  const [groupLevels, setGroupLevels] = useState<GroupLevel[]>([]);
  const [perms, setPerms] = useState<string[]>([]);
  const [enabled, setEnabled] = useState(true);
  const [offUntil, setOffUntil] = useState("");
  const [saveBusy, setSaveBusy] = useState(false);
  const [saveErr, setSaveErr] = useState<string | null>(null);

  const [deleteTarget, setDeleteTarget] = useState<RoleDef | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);

  const rolesQ = useQuery({
    queryKey: ["governance", "roles"],
    queryFn: () => api.get<RolesResponse>("/api/roles"),
  });

  const groupsQ = useQuery({
    queryKey: ["groups"],
    queryFn: () => api.get<{ groups: { name: string; os: string }[] }>("/api/groups"),
  });
  const groups = groupsQ.data?.groups ?? [];
  const roles = rolesQ.data?.roles ?? [];
  const permissions = rolesQ.data?.permissions ?? [];

  const permDesc = useMemo(() => {
    const map = new Map<string, PermissionDef>();
    for (const p of permissions) map.set(p.key, p);
    return map;
  }, [permissions]);

  const areas = useMemo(
    () => Array.from(new Set(permissions.map((p) => p.area))),
    [permissions],
  );

  function openCreate() {
    setEditingRole(null);
    setName("");
    setDescription("");
    setRunMax("minor");
    setGroupLevels([]);
    setPerms(["view", "run.execute"]);
    setEnabled(true);
    setOffUntil("");
    setSaveErr(null);
    setDialogOpen(true);
  }

  function openEdit(r: RoleDef) {
    setEditingRole(r);
    setName(r.name);
    setDescription(r.description);
    setRunMax(r.run_max || "");
    setGroupLevels([...(r.group_limits ?? [])]);
    setPerms([...r.permissions]);
    setEnabled(!r.off);
    setOffUntil(r.off && r.disabled_until ? toLocalInput(r.disabled_until) : "");
    setSaveErr(null);
    setDialogOpen(true);
  }

  function togglePerm(key: string) {
    setPerms((prev) => (prev.includes(key) ? prev.filter((x) => x !== key) : [...prev, key]));
  }

  async function handleSave() {
    setSaveBusy(true);
    setSaveErr(null);
    try {
      const roleName = editingRole ? editingRole.name : name.trim();
      if (editingRole) {
        await api.put(`/api/roles/${encodeURIComponent(roleName)}`, { description, run_max: runMax, permissions: perms });
      } else {
        await api.post("/api/roles", { name: roleName, description, run_max: runMax, permissions: perms });
      }
      const filled = groupLevels.filter((g) => g.action_group);
      const before = JSON.stringify(editingRole?.group_limits ?? []);
      if (JSON.stringify(filled) !== before) {
        await api.put(`/api/roles/${encodeURIComponent(roleName)}/group-limits`, { limits: filled });
      }
      const untilMs = offUntil ? new Date(offUntil).getTime() : 0;
      const wasOff = !!editingRole?.off;
      const untilChanged = !enabled && untilMs !== (editingRole?.disabled_until ?? 0);
      if (editingRole && (enabled === wasOff || untilChanged)) {
        await api.put(`/api/roles/${encodeURIComponent(roleName)}/enabled`, { enabled, until_ms: enabled ? 0 : untilMs });
      }
      toast.push(`Role ${roleName} ${editingRole ? "updated" : "created"}.`, "ok");
      setDialogOpen(false);
      void qc.invalidateQueries({ queryKey: ["governance", "roles"] });
    } catch (e) {
      setSaveErr(e instanceof Error ? e.message : "Failed to save role");
    } finally {
      setSaveBusy(false);
    }
  }

  async function handleDelete() {
    if (!deleteTarget) return;
    setDeleteBusy(true);
    try {
      await api.del(`/api/roles/${encodeURIComponent(deleteTarget.name)}`);
      toast.push(`Role ${deleteTarget.name} deleted.`, "ok");
      setDeleteTarget(null);
      void qc.invalidateQueries({ queryKey: ["governance", "roles"] });
    } catch (e) {
      toast.push(e instanceof Error ? e.message : "Failed to delete role", "error");
    } finally {
      setDeleteBusy(false);
    }
  }

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Roles and permissions</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              A role is a set of permissions plus a level, with its own level for some action groups if needed:
              holders&apos; own runs at or below the level for their targets start without approval (above it, one
              approver up the chain decides), and as approvers (with run.approve) they decide requests at or below it.
              People and AI tokens hold one or more roles and follow the same rules. See{" "}
              <button
                type="button"
                onClick={() => navigate("help/roles")}
                className="text-[var(--accent)] hover:underline cursor-pointer"
              >
                Help → Roles and permissions
              </button>
              .
            </p>
          </div>
          {canEdit && (
            <Button variant="primary" size="sm" onClick={openCreate}>
              <Plus className="h-3.5 w-3.5" />
              New role
            </Button>
          )}
        </CardHeader>
      </Card>

      {rolesQ.isLoading ? (
        <Card>
          <CardBody className="space-y-2">
            <Skeleton className="h-20 w-full" />
            <Skeleton className="h-20 w-full" />
          </CardBody>
        </Card>
      ) : rolesQ.isError ? (
        <Card>
          <CardBody>
            <FieldError
              message={rolesQ.error instanceof Error ? rolesQ.error.message : "Failed to load roles."}
            />
          </CardBody>
        </Card>
      ) : (
        roles.map((r) => (
          <Card key={r.name}>
            <CardHeader>
              <div>
                <div className="flex items-center gap-2">
                  <CardTitle>{r.name}</CardTitle>
                  {r.builtin ? <Badge>built-in</Badge> : <Badge tone="accent">custom</Badge>}
                  {r.off && (
                    <span data-testid={`role-off-${r.name}`}>
                      <Badge tone="danger">
                        Off{r.disabled_until ? ` · back on at ${new Date(r.disabled_until).toLocaleString()}` : ""}
                      </Badge>
                    </span>
                  )}
                </div>
                {r.description && (
                  <p className="mt-0.5 text-xs text-[var(--text-muted)] m-0">{r.description}</p>
                )}
              </div>
              <div className="flex items-center gap-1.5">
                {canEdit && r.name !== "admin" && (
                  <Button size="sm" variant="secondary" onClick={() => openEdit(r)}>
                    <Pencil className="h-3.5 w-3.5" />
                    Edit
                  </Button>
                )}
                {canEdit && !r.builtin && (
                  <Button size="sm" variant="danger" onClick={() => setDeleteTarget(r)}>
                    <Trash2 className="h-3.5 w-3.5" />
                    Delete
                  </Button>
                )}
              </div>
            </CardHeader>
            <CardBody className="space-y-3">
              <div className="flex flex-wrap gap-1">
                {r.permissions.map((k) => (
                  <span key={k} title={permDesc.get(k)?.description || ""}>
                    <Badge>{k}</Badge>
                  </span>
                ))}
              </div>
              <div className="flex flex-wrap items-center gap-3 text-xs text-[var(--text-muted)]">
                <span className="inline-flex items-center gap-1.5" data-testid={`role-level-${r.name}`}>
                  Level:{" "}
                  {r.run_max ? (
                    <SeverityPill severity={r.run_max} />
                  ) : (
                    <strong className="text-[var(--text-primary)]">none</strong>
                  )}
                </span>
                {(r.group_limits ?? []).map((g) => (
                  <span key={g.action_group} className="inline-flex items-center gap-1">
                    · {g.action_group}:{" "}
                    {g.level ? <SeverityPill severity={g.level} /> : <strong className="text-[var(--text-primary)]">none</strong>}
                  </span>
                ))}
                <span>·</span>
                <span>
                  Held by:{" "}
                  <strong className="text-[var(--text-primary)]">
                    {r.holders.length > 0 ? r.holders.join(", ") : "nobody"}
                  </strong>
                </span>
              </div>
            </CardBody>
          </Card>
        ))
      )}

      <Dialog
        open={dialogOpen}
        onOpenChange={setDialogOpen}
        title={editingRole ? `Edit ${editingRole.name}` : "New role"}
        maxWidth="max-w-xl"
        footer={
          <>
            <Button variant="secondary" onClick={() => setDialogOpen(false)} disabled={saveBusy}>
              Cancel
            </Button>
            <Button variant="primary" onClick={() => void handleSave()} disabled={saveBusy}>
              {saveBusy ? "Saving..." : editingRole ? "Save" : "Create"}
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          {editingRole && (
            <div className="space-y-1.5" data-testid="role-enabled">
              <div className="flex items-center gap-2">
                <Switch checked={enabled} onChange={setEnabled} label="Enabled" />
                <span className="text-sm">{enabled ? "Enabled" : "Off"}</span>
              </div>
              {!enabled && (
                <div className="flex flex-wrap items-center gap-2">
                  <Label htmlFor="role-off-until-kind">Off until</Label>
                  <Select
                    id="role-off-until-kind"
                    value={offUntil ? "date" : "manual"}
                    onChange={(e) => setOffUntil(e.target.value === "date" ? toLocalInput(Date.now() + 86_400_000) : "")}
                  >
                    <option value="manual">Until I turn it back on</option>
                    <option value="date">A date and time</option>
                  </Select>
                  {offUntil && (
                    <Input
                      id="role-off-until"
                      aria-label="Back on at"
                      type="datetime-local"
                      value={offUntil}
                      onChange={(e) => setOffUntil(e.target.value)}
                      className="w-auto"
                    />
                  )}
                </div>
              )}
              <p className="text-xs text-[var(--text-muted)] m-0">
                While off, the role grants nothing to the people and AI tokens holding it. A holder left with no role
                that is on cannot sign in or use tokens; pending approvals they would decide pass on up the chain;
                schedules and incident actions running as it are refused.
              </p>
            </div>
          )}
          {!editingRole && (
            <div>
              <Label htmlFor="role-name">Name</Label>
              <Input
                id="role-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. approver-minor"
                required
              />
            </div>
          )}
          <div>
            <Label htmlFor="role-desc">Description</Label>
            <Input
              id="role-desc"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="What this role is for"
            />
          </div>
          <div>
            <Label htmlFor="role-run-max">Level</Label>
            <Select id="role-run-max" value={runMax} onChange={(e) => setRunMax(e.target.value)}>
              <option value="">none</option>
              {SEVS.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </Select>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              For people and AI alike: a holder&apos;s own run at or below this starts without approval; above it, it
              goes to the first approver up their chain whose level covers it. As an approver (run.approve), a holder
              decides requests at or below it. An AI schedule or incident AI action acting as a token of this role is
              approved once up to it, and its runs above it are refused.
            </p>
          </div>
          <div className="space-y-1.5" data-testid="role-group-levels">
            <Label>Level per action group</Label>
            {groupLevels.map((g, i) => (
              <div key={i} className="flex items-center gap-2">
                <Select
                  aria-label={`Action group ${i + 1}`}
                  value={g.action_group}
                  onChange={(e) => setGroupLevels(groupLevels.map((x, k) => (k === i ? { ...x, action_group: e.target.value } : x)))}
                >
                  <option value="">choose a group</option>
                  {groups
                    .filter((x) => x.name === g.action_group || !groupLevels.some((y) => y.action_group === x.name))
                    .map((x) => (
                      <option key={x.name} value={x.name}>
                        {x.name} ({x.os})
                      </option>
                    ))}
                </Select>
                <Select
                  aria-label={`Level for group ${i + 1}`}
                  value={g.level}
                  onChange={(e) => setGroupLevels(groupLevels.map((x, k) => (k === i ? { ...x, level: e.target.value } : x)))}
                >
                  <option value="">none</option>
                  {SEVS.map((s) => (
                    <option key={s} value={s}>
                      {s}
                    </option>
                  ))}
                </Select>
                <Button size="sm" variant="ghost" aria-label={`Remove group ${i + 1}`} onClick={() => setGroupLevels(groupLevels.filter((_, k) => k !== i))}>
                  <Trash2 className="h-3.5 w-3.5" />
                </Button>
              </div>
            ))}
            <Button size="sm" variant="secondary" onClick={() => setGroupLevels([...groupLevels, { action_group: "", level: runMax || "normal" }])}>
              <Plus className="h-3.5 w-3.5" />
              Add a group level
            </Button>
            <p className="m-0 text-xs text-[var(--text-muted)]">
              Only the groups that differ: for example warning on development groups, normal on production. A run on
              several groups uses the strictest one; a host outside any group uses the level above.
            </p>
          </div>
          <div>
            <Label>Permissions</Label>
            <div className="max-h-72 overflow-y-auto rounded-lg border border-[var(--border-default)] p-2.5 space-y-3">
              {areas.map((area) => (
                <div key={area} className="space-y-1">
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                    {area}
                  </div>
                  {permissions
                    .filter((p) => p.area === area)
                    .map((p) => (
                      <label
                        key={p.key}
                        className="flex items-start gap-2 text-xs cursor-pointer py-0.5"
                      >
                        <input
                          type="checkbox"
                          checked={perms.includes(p.key)}
                          onChange={() => togglePerm(p.key)}
                          className="mt-0.5"
                        />
                        <span>
                          <strong className="font-mono text-[var(--text-primary)]">
                            {p.key}
                            {p.ceiling ? " ★" : ""}
                          </strong>{" "}
                          <span className="text-[var(--text-muted)]">{p.description}</span>
                        </span>
                      </label>
                    ))}
                </div>
              ))}
            </div>
          </div>
          <FieldError message={saveErr} />
        </div>
      </Dialog>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(v) => {
          if (!v && !deleteBusy) setDeleteTarget(null);
        }}
        title={deleteTarget ? `Delete role ${deleteTarget.name}?` : "Delete role?"}
        description="Only a custom role nobody holds can be deleted."
        confirmLabel="Delete"
        confirmVariant="danger"
        busy={deleteBusy}
        onConfirm={handleDelete}
      />
    </div>
  );
}

/** The page on its own screen (sidebar Admin). */
export function RolesView({ me }: RoutePageProps) {
  return (
    <PageLayout archetype="fluid">
      <RolesPage me={me} />
    </PageLayout>
  );
}
