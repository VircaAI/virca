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
import { Card, CardBody, CardHeader, CardTitle, Skeleton } from "../../../components/ui/Card";
import { ConfirmDialog, Dialog } from "../../../components/ui/Dialog";
import { FieldError, Input, Label, Select } from "../../../components/ui/Input";
import { useToast } from "../../../components/ui/Toast";
import { navigate } from "../../../router/hashRouter";
import {
  SEVS,
  type PermissionDef,
  type RoleDef,
  type RolesResponse,
} from "../../users/ApproverDialog";

export function RolesPage({ me }: { me: MeResponse }) {
  const qc = useQueryClient();
  const toast = useToast();
  const canEdit = me.permissions.includes("roles.manage");

  const [dialogOpen, setDialogOpen] = useState(false);
  const [editingRole, setEditingRole] = useState<RoleDef | null>(null);
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [decideMax, setDecideMax] = useState("");
  const [runMax, setRunMax] = useState("");
  const [perms, setPerms] = useState<string[]>([]);
  const [saveBusy, setSaveBusy] = useState(false);
  const [saveErr, setSaveErr] = useState<string | null>(null);

  const [deleteTarget, setDeleteTarget] = useState<RoleDef | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);

  const rolesQ = useQuery({
    queryKey: ["governance", "roles"],
    queryFn: () => api.get<RolesResponse>("/api/roles"),
  });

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
    setDecideMax("");
    setRunMax("");
    setPerms(["view"]);
    setSaveErr(null);
    setDialogOpen(true);
  }

  function openEdit(r: RoleDef) {
    setEditingRole(r);
    setName(r.name);
    setDescription(r.description);
    setDecideMax(r.decide_max || "");
    setRunMax(r.run_max || "");
    setPerms([...r.permissions]);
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
      if (editingRole) {
        await api.put(`/api/roles/${encodeURIComponent(editingRole.name)}`, {
          description,
          decide_max: decideMax,
          run_max: runMax,
          permissions: perms,
        });
        toast.push(`Role ${editingRole.name} updated.`, "ok");
      } else {
        await api.post("/api/roles", {
          name: name.trim(),
          description,
          decide_max: decideMax,
          run_max: runMax,
          permissions: perms,
        });
        toast.push(`Role ${name.trim()} created.`, "ok");
      }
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
              A role is a set of permissions plus a decision ceiling. People and AI tokens hold one
              or more roles and follow the same rules. See{" "}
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
                <span className="inline-flex items-center gap-1.5">
                  Decides up to:{" "}
                  {r.decide_max ? (
                    <SeverityPill severity={r.decide_max} />
                  ) : (
                    <strong className="text-[var(--text-primary)]">nothing</strong>
                  )}
                </span>
                <span>·</span>
                <span className="inline-flex items-center gap-1.5">
                  Runs up to:{" "}
                  {r.run_max ? (
                    <SeverityPill severity={r.run_max} />
                  ) : (
                    <strong className="text-[var(--text-primary)]">nothing</strong>
                  )}
                </span>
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
            <Label htmlFor="role-ceiling">Decides up to (for permissions marked ★)</Label>
            <Select
              id="role-ceiling"
              value={decideMax}
              onChange={(e) => setDecideMax(e.target.value)}
            >
              <option value="">nothing</option>
              {SEVS.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </Select>
          </div>
          <div>
            <Label htmlFor="role-run-max">Runs up to (ActionBooks and ActionFlows)</Label>
            <Select id="role-run-max" value={runMax} onChange={(e) => setRunMax(e.target.value)}>
              <option value="">nothing</option>
              {SEVS.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </Select>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              For people and AI alike: a run above this is refused outright, never sent for approval. An AI schedule or
              incident AI action acting as a token of this role runs within it without asking each time.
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
