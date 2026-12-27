// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, LockOpen, Plus, Search, ShieldCheck, Trash2, UserCog } from "lucide-react";
import { useMemo, useState } from "react";
import { api } from "../../api/client";
import { PageLayout } from "../../components/layout/PageLayout";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../components/ui/Card";
import { Dialog } from "../../components/ui/Dialog";
import { FieldError, Input, Label, Select } from "../../components/ui/Input";
import { useToast } from "../../components/ui/Toast";
import { when } from "../../lib/format";
import type { RoutePageProps } from "../../router/routes";
import {
  ApproverCell,
  ApproverDialog,
  computeApproverChoices,
  ExpiryBadge,
  splitRoles,
  TEMP_CHOICES,
  type ApproverPrincipal,
  type ApproversOverview,
  type McpTokenRecord,
  type RoleDef,
  type RolesResponse,
  type UserRecord,
} from "./ApproverDialog";

import { SlackMapping } from "./SlackMapping";
import { StarterAccountsCard } from "./StarterAccountsCard";
import { DeleteUserDialog } from "./DeleteUserDialog";
import type { IssuedInvite, OneTimeResult } from "./InviteBanner";

interface ApproverOfEntry {
  principal: string;
  sole: boolean;
}

interface PendingDisableAction {
  username: string;
  payload: {
    role: string;
    disabled: boolean;
    password?: string;
    expires_hours?: number;
  };
  affected: ApproverOfEntry[];
}

export function UsersPage(props: RoutePageProps) {
  // Route changes discard one-time results, including a switch between #users and #users/slack.
  return <PageLayout archetype="fluid"><UserManagement key={props.route.raw} {...props} /></PageLayout>;
}

function UserManagement({ me, route }: RoutePageProps) {
  const qc = useQueryClient();
  const toast = useToast();
  const canApprovers = me.permissions.includes("approvers.manage");

  const [result, setResult] = useState<OneTimeResult | null>(null);
  const [issuing, setIssuing] = useState(false);
  async function issueInvite(username: string) {
    setIssuing(true);
    setResult(null);
    setPageError(null);
    try {
      const invite = await api.post<IssuedInvite>("/api/users/" + encodeURIComponent(username) + "/invite", {});
      setResult(invite);
      refreshAll();
    } catch (e) {
      setPageError(e instanceof Error ? e.message : "Could not issue invite");
    } finally {
      setIssuing(false);
    }
  }
  const [unlocking, setUnlocking] = useState<string | null>(null);
  async function unlock(username: string) {
    setUnlocking(username);
    setPageError(null);
    try {
      await api.post("/api/users/" + encodeURIComponent(username) + "/unlock", {});
      toast.push(`User ${username} unlocked.`, "ok");
      refreshAll();
    } catch (e) {
      setPageError(e instanceof Error ? e.message : "Could not unlock the user");
    } finally {
      setUnlocking(null);
    }
  }
  const [search, setSearch] = useState("");
  const [pageError, setPageError] = useState<string | null>(null);

  // Add user dialog state
  const [addOpen, setAddOpen] = useState(false);
  const [newUsername, setNewUsername] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [newRoles, setNewRoles] = useState<string[]>(["operator", "supervisor"]);
  const [newExpiry, setNewExpiry] = useState("0");
  const [addBusy, setAddBusy] = useState(false);
  const [addErr, setAddErr] = useState<string | null>(null);

  // Edit user dialog state
  const [editing, setEditing] = useState<UserRecord | null>(null);
  const [editRoles, setEditRoles] = useState<string[]>([]);
  const [editDisabled, setEditDisabled] = useState(false);
  const [editPassword, setEditPassword] = useState("");
  const [editExpiry, setEditExpiry] = useState("");
  const [editBusy, setEditBusy] = useState(false);
  const [editErr, setEditErr] = useState<string | null>(null);

  // Deactivation / approval-reassignment confirmation dialog state
  const [disablePending, setDisablePending] = useState<PendingDisableAction | null>(null);
  const [replaceWith, setReplaceWith] = useState("");
  const [disableBusy, setDisableBusy] = useState(false);
  const [disableErr, setDisableErr] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<string | null>(null);

  // Upper approver dialog state
  const [approverTarget, setApproverTarget] = useState<string | null>(null);

  const usersQ = useQuery({
    queryKey: ["governance", "users"],
    queryFn: () => api.get<UserRecord[]>("/api/users"),
  });

  const approversQ = useQuery({
    queryKey: ["governance", "approvers"],
    queryFn: () =>
      api
        .get<ApproversOverview>("/api/approvers")
        .catch(() => ({ principals: [] as ApproverPrincipal[], gaps: 0, default_approvers: [] as string[] })),
  });

  const rolesQ = useQuery({
    queryKey: ["governance", "roles"],
    queryFn: () => api.get<RolesResponse>("/api/roles").catch(() => ({ roles: [] as RoleDef[], permissions: [] })),
  });

  const tokensQ = useQuery({
    queryKey: ["governance", "mcp-tokens"],
    queryFn: () =>
      api.get<{ tokens: McpTokenRecord[] }>("/api/mcp-tokens").catch(() => ({ tokens: [] as McpTokenRecord[] })),
    enabled: Boolean(disablePending),
  });

  const users = usersQ.data ?? [];
  const roles = rolesQ.data?.roles ?? [];
  const offRoles = new Set(roles.filter((r) => r.off).map((r) => r.name));
  const overview = approversQ.data;

  const byPrincipal = useMemo(() => {
    const map = new Map<string, ApproverPrincipal>();
    for (const p of overview?.principals ?? []) {
      map.set(p.principal, p);
    }
    return map;
  }, [overview]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return users;
    return users.filter((u) => u.username.toLowerCase().includes(q) || u.role.toLowerCase().includes(q));
  }, [users, search]);

  const replacementChoices = useMemo(() => {
    if (!disablePending) return [];
    return computeApproverChoices(users, tokensQ.data?.tokens ?? [], roles, false).filter(
      (c) => c.name !== disablePending.username,
    );
  }, [disablePending, users, tokensQ.data, roles]);

  function refreshAll() {
    void qc.invalidateQueries({ queryKey: ["governance", "users"] });
    void qc.invalidateQueries({ queryKey: ["governance", "approvers"] });
  }

  function toggleRole(list: string[], roleName: string): string[] {
    return list.includes(roleName) ? list.filter((r) => r !== roleName) : [...list, roleName];
  }

  function openAddDialog() {
    setNewUsername("");
    setNewPassword("");
    setNewRoles(["operator", "supervisor"]);
    setNewExpiry("0");
    setAddErr(null);
    setAddOpen(true);
  }

  async function handleAddUser() {
    if (!newUsername.trim()) {
      setAddErr("Username is required.");
      return;
    }
    if (!newPassword) {
      setAddErr("Password is required.");
      return;
    }
    setAddBusy(true);
    setAddErr(null);
    try {
      await api.post("/api/users", {
        username: newUsername.trim(),
        role: newRoles.join(","),
        password: newPassword,
        expires_hours: Number(newExpiry || 0),
      });
      toast.push(`User ${newUsername.trim()} created.`, "ok");
      setAddOpen(false);
      refreshAll();
    } catch (e) {
      setAddErr(e instanceof Error ? e.message : "Failed to create user");
    } finally {
      setAddBusy(false);
    }
  }

  function openEditDialog(u: UserRecord) {
    setEditing(u);
    setEditRoles(splitRoles(u.role));
    setEditDisabled(u.disabled);
    setEditPassword("");
    setEditExpiry("");
    setEditErr(null);
  }

  async function handleSaveEdit() {
    if (!editing) return;
    const payload: PendingDisableAction["payload"] = {
      role: editRoles.join(","),
      disabled: editDisabled,
    };
    if (editPassword) payload.password = editPassword;
    if (editExpiry !== "") payload.expires_hours = Number(editExpiry);

    // If disabling a currently active user, check who they approve for and require confirmation.
    if (payload.disabled && !editing.disabled) {
      setEditBusy(true);
      setEditErr(null);
      try {
        const res = await api
          .get<{ principals: ApproverOfEntry[] }>(`/api/approvers/of/${encodeURIComponent(editing.username)}`)
          .catch(() => ({ principals: [] as ApproverOfEntry[] }));
        setDisablePending({
          username: editing.username,
          payload,
          affected: res.principals ?? [],
        });
        setReplaceWith("");
        setDisableErr(null);
        setEditing(null);
      } finally {
        setEditBusy(false);
      }
      return;
    }

    setEditBusy(true);
    setEditErr(null);
    try {
      await api.put(`/api/users/${encodeURIComponent(editing.username)}`, payload);
      toast.push(`User ${editing.username} updated.`, "ok");
      setEditing(null);
      refreshAll();
    } catch (e) {
      setEditErr(e instanceof Error ? e.message : "Failed to update user");
    } finally {
      setEditBusy(false);
    }
  }

  async function handleConfirmDisable() {
    if (!disablePending) return;
    setDisableBusy(true);
    setDisableErr(null);
    setPageError(null);
    try {
      if (disablePending.affected.length > 0 && canApprovers) {
        await api.post("/api/approvers/replace", {
          from: disablePending.username,
          to: replaceWith,
        });
      }
      await api.put(`/api/users/${encodeURIComponent(disablePending.username)}`, disablePending.payload);
      toast.push(`User ${disablePending.username} disabled.`, "ok");
      setDisablePending(null);
      refreshAll();
    } catch (e) {
      const msg = e instanceof Error ? e.message : "Failed to disable user";
      setDisableErr(msg);
      setPageError(msg);
    } finally {
      setDisableBusy(false);
    }
  }

  const now = Date.now();
  const soleCount = disablePending?.affected.filter((p) => p.sole).length ?? 0;

  return (
    <div className="space-y-4">
      <DeleteUserDialog username={deleteTarget} onClose={() => setDeleteTarget(null)} />
      {me.roles.includes("admin") && <StarterAccountsCard />}
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Users</CardTitle>
            {overview && overview.gaps > 0 && (
              <p className="mt-1 text-xs text-[var(--warn-ink)] m-0">
                {overview.gaps} without an available upper approver (their requests go to the default approvers).
              </p>
            )}
          </div>
          <div className="flex items-center gap-2">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]" />
              <Input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter users or roles"
                aria-label="Filter users"
                className="pl-8 w-52"
              />
            </div>
            <Button variant="primary" onClick={openAddDialog}>
              <Plus className="h-3.5 w-3.5" />
              Add user
            </Button>
          </div>
        </CardHeader>

        <CardBody className="p-0">
          {pageError && (
            <div className="px-4 py-2 border-b border-[var(--border-default)]">
              <FieldError message={pageError} />
            </div>
          )}

          {usersQ.isLoading ? (
            <div className="p-4 space-y-2">
              <Skeleton className="h-8 w-full" />
              <Skeleton className="h-8 w-full" />
              <Skeleton className="h-8 w-full" />
            </div>
          ) : usersQ.isError ? (
            <div className="p-4">
              <FieldError message={usersQ.error instanceof Error ? usersQ.error.message : "Failed to load users."} />
            </div>
          ) : filtered.length === 0 ? (
            <div className="p-4">
              <EmptyState title="No users found" description="Try adjusting your filter or add a new user." />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="virca-table">
                <thead>
                  <tr>
                    <th>Username</th>
                    <th>Roles</th>
                    <th>Status</th>
                    <th>Upper approver</th>
                    <th>Created</th>
                    <th className="text-right">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((u) => {
                    const isExpired = Boolean(u.expires_ms && u.expires_ms <= now);
                    const isLocked = u.locked_until_ms > now;
                    return (
                      <tr key={u.username}>
                        <td className="font-semibold text-[var(--text-primary)]">{u.username}</td>
                        <td>
                          <div className="flex flex-wrap gap-1">
                            {splitRoles(u.role).map((r) => (
                              <Badge key={r} tone={offRoles.has(r) ? "danger" : undefined}>
                                {offRoles.has(r) ? `${r} (off)` : r}
                              </Badge>
                            ))}
                          </div>
                        </td>
                        <td>
                          <div className="flex flex-wrap items-center gap-1">
                            {u.disabled ? (
                              <Badge tone="danger">disabled</Badge>
                            ) : isLocked ? (
                              <Badge tone="warn">locked</Badge>
                            ) : !isExpired ? (
                              <Badge tone="ok">active</Badge>
                            ) : null}
                            {!u.disabled && u.invited && (
                              <span title="Waiting for password setup">
                                <Badge tone="accent">invited</Badge>
                              </span>
                            )}
                            {!u.disabled && <ExpiryBadge expiresMs={u.expires_ms} />}
                          </div>
                        </td>
                        <td>
                          {u.disabled ? (
                            <span className="text-xs text-[var(--text-muted)]">—</span>
                          ) : (
                            <ApproverCell principal={byPrincipal.get(u.username)} />
                          )}
                        </td>
                        <td className="text-xs text-[var(--text-muted)] whitespace-nowrap">{when(u.created_ms)}</td>
                        <td>
                          <div className="flex justify-end gap-1.5">
                            {!u.disabled && isLocked && (
                              <Button
                                size="sm"
                                disabled={unlocking === u.username}
                                title={`Locked after wrong passwords until ${when(u.locked_until_ms)}`}
                                onClick={() => unlock(u.username)}
                              >
                                <LockOpen className="h-3.5 w-3.5" />
                                Unlock
                              </Button>
                            )}
                            {!u.disabled && !isExpired && (
                              <Button
                                size="sm"
                                disabled={issuing}
                                title="Replaces any unused password setup link"
                                onClick={() => issueInvite(u.username)}
                              >
                                {u.invited ? "Resend invite" : "Invite link"}
                              </Button>
                            )}
                            {!u.disabled && canApprovers && (
                              <Button size="sm" variant="secondary" onClick={() => setApproverTarget(u.username)}>
                                <ShieldCheck className="h-3.5 w-3.5" />
                                Upper approver
                              </Button>
                            )}
                            <Button size="sm" variant="secondary" onClick={() => openEditDialog(u)}>
                              <UserCog className="h-3.5 w-3.5" />
                              Edit
                            </Button>
                            {u.disabled && u.username !== "admin" && u.username !== me.username && (
                              <Button size="sm" variant="danger" onClick={() => setDeleteTarget(u.username)}>
                                <Trash2 className="h-3.5 w-3.5" />
                                Delete…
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
        </CardBody>
      </Card>

      {usersQ.isSuccess && me.permissions.includes("users.manage") && (
        <SlackMapping
          users={users}
          roles={roles}
          jump={route.segments[0] === "slack"}
          canConfigure={me.permissions.includes("settings.manage")}
          result={result}
          onResult={setResult}
        />
      )}

      {/* Add User Dialog */}
      <Dialog
        open={addOpen}
        onOpenChange={setAddOpen}
        title="Add user"
        description="A person usually has operator + supervisor roles."
        footer={
          <>
            <Button variant="secondary" onClick={() => setAddOpen(false)} disabled={addBusy}>
              Cancel
            </Button>
            <Button variant="primary" onClick={() => void handleAddUser()} disabled={addBusy}>
              {addBusy ? "Creating..." : "Create"}
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <div>
            <Label htmlFor="add-username">Username</Label>
            <Input
              id="add-username"
              value={newUsername}
              onChange={(e) => setNewUsername(e.target.value)}
              placeholder="e.g. alice"
              autoComplete="off"
            />
          </div>
          <div>
            <Label>Roles</Label>
            <div className="max-h-44 overflow-y-auto rounded-lg border border-[var(--border-default)] p-2 space-y-1.5">
              {roles.map((r) => (
                <label key={r.name} className="flex items-start gap-2 text-xs cursor-pointer">
                  <input
                    type="checkbox"
                    checked={newRoles.includes(r.name)}
                    onChange={() => setNewRoles((prev) => toggleRole(prev, r.name))}
                    className="mt-0.5"
                  />
                  <span>
                    <strong className="text-[var(--text-primary)]">{r.name}</strong>{" "}
                    <span className="text-[var(--text-muted)]">{r.description}</span>
                  </span>
                </label>
              ))}
            </div>
          </div>
          <div>
            <Label htmlFor="add-password">Password</Label>
            <Input
              id="add-password"
              type="password"
              autoComplete="new-password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
            />
          </div>
          <div>
            <Label htmlFor="add-expiry">Temporary (optional)</Label>
            <Select id="add-expiry" value={newExpiry} onChange={(e) => setNewExpiry(e.target.value)}>
              {TEMP_CHOICES.map(([hours, label]) => (
                <option key={hours} value={String(hours)}>
                  {label}
                </option>
              ))}
            </Select>
          </div>
          <FieldError message={addErr} />
        </div>
      </Dialog>

      {/* Edit User Dialog */}
      <Dialog
        open={Boolean(editing)}
        onOpenChange={(v) => {
          if (!v) setEditing(null);
        }}
        title={editing ? `Edit ${editing.username}` : "Edit user"}
        footer={
          <>
            <Button variant="secondary" onClick={() => setEditing(null)} disabled={editBusy}>
              Cancel
            </Button>
            <Button variant="primary" onClick={() => void handleSaveEdit()} disabled={editBusy}>
              {editBusy ? "Saving..." : "Save"}
            </Button>
          </>
        }
      >
        {editing && (
          <div className="space-y-3">
            <div>
              <Label>Roles</Label>
              <div className="max-h-44 overflow-y-auto rounded-lg border border-[var(--border-default)] p-2 space-y-1.5">
                {roles.map((r) => (
                  <label key={r.name} className="flex items-start gap-2 text-xs cursor-pointer">
                    <input
                      type="checkbox"
                      checked={editRoles.includes(r.name)}
                      onChange={() => setEditRoles((prev) => toggleRole(prev, r.name))}
                      className="mt-0.5"
                    />
                    <span>
                      <strong className="text-[var(--text-primary)]">{r.name}</strong>{" "}
                      <span className="text-[var(--text-muted)]">{r.description}</span>
                    </span>
                  </label>
                ))}
              </div>
            </div>
            <div>
              <Label htmlFor="edit-status">Status</Label>
              <Select
                id="edit-status"
                value={editDisabled ? "disabled" : "active"}
                onChange={(e) => setEditDisabled(e.target.value === "disabled")}
              >
                <option value="active">active</option>
                <option value="disabled">disabled</option>
              </Select>
            </div>
            <div>
              <Label htmlFor="edit-password">New password (leave empty to keep)</Label>
              <Input
                id="edit-password"
                type="password"
                autoComplete="new-password"
                value={editPassword}
                onChange={(e) => setEditPassword(e.target.value)}
              />
            </div>
            <div>
              <Label htmlFor="edit-expiry">
                Temporary
                {editing.expires_ms
                  ? ` (now ${editing.expires_ms <= Date.now() ? "expired" : `ends ${when(editing.expires_ms)}`})`
                  : ""}
              </Label>
              <Select id="edit-expiry" value={editExpiry} onChange={(e) => setEditExpiry(e.target.value)}>
                <option value="">Keep as is</option>
                {TEMP_CHOICES.map(([hours, label]) => (
                  <option key={hours} value={String(hours)}>
                    {hours ? `From now: ${label}` : label}
                  </option>
                ))}
              </Select>
            </div>
            <FieldError message={editErr} />
          </div>
        )}
      </Dialog>

      {/* Disable Confirmation + Approval Reassignment Warning Dialog */}
      <Dialog
        open={Boolean(disablePending)}
        onOpenChange={(v) => {
          if (!v && !disableBusy) setDisablePending(null);
        }}
        title={disablePending ? `Disable ${disablePending.username}` : "Disable user"}
        footer={
          <>
            <Button variant="secondary" onClick={() => setDisablePending(null)} disabled={disableBusy}>
              Cancel
            </Button>
            <Button variant="danger" onClick={() => void handleConfirmDisable()} disabled={disableBusy}>
              {disableBusy ? "Disabling..." : "Disable user"}
            </Button>
          </>
        }
      >
        {disablePending && (
          <div className="space-y-3 text-xs">
            <div className="flex items-start gap-2 rounded-lg border border-[var(--warn)]/40 bg-[var(--warn-soft)] p-3 text-[var(--text-primary)]">
              <AlertTriangle className="h-4 w-4 shrink-0 text-[var(--warn)] mt-0.5" />
              <div className="space-y-1">
                {disablePending.affected.length > 0 ? (
                  <>
                    <p className="m-0 font-medium">
                      {disablePending.username} is an approver for {disablePending.affected.length} user(s) or token(s)
                      {soleCount > 0 ? `, and the only available approver for ${soleCount} of them` : ""}.
                    </p>
                    <p className="m-0 text-[var(--text-secondary)]">
                      Pending requests that only {disablePending.username} could approve will be reassigned
                      automatically, and their pending requests and delegations will be cleared.
                    </p>
                  </>
                ) : (
                  <p className="m-0">
                    Disabling <strong>{disablePending.username}</strong> revokes sign-in access, cancels pending
                    requests they made, clears delegations, and reassigns any pending approvals assigned only to them.
                  </p>
                )}
              </div>
            </div>

            {disablePending.affected.length > 0 && (
              <>
                <div className="rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)] p-2.5">
                  <div className="text-[11px] font-medium text-[var(--text-muted)] mb-1">Affected principals</div>
                  <div className="flex flex-wrap gap-1.5">
                    {disablePending.affected.map((p) => (
                      <Badge key={p.principal} tone={p.sole ? "warn" : "neutral"}>
                        {p.principal}
                        {p.sole ? " (only approver)" : ""}
                      </Badge>
                    ))}
                  </div>
                </div>

                {canApprovers && (
                  <div>
                    <Label htmlFor="replace-approver-select">Replace {disablePending.username} with</Label>
                    <Select
                      id="replace-approver-select"
                      value={replaceWith}
                      onChange={(e) => setReplaceWith(e.target.value)}
                      disabled={disableBusy}
                    >
                      <option value="">Nobody (remove only)</option>
                      {replacementChoices.map((c) => (
                        <option key={c.name} value={c.name}>
                          {c.name} · {c.roles}
                        </option>
                      ))}
                    </Select>
                  </div>
                )}
              </>
            )}

            <FieldError message={disableErr} />
          </div>
        )}
      </Dialog>

      {/* Upper Approver Dialog */}
      <ApproverDialog
        open={Boolean(approverTarget)}
        onOpenChange={(v) => {
          if (!v) setApproverTarget(null);
        }}
        principal={approverTarget}
        currentUpper={approverTarget ? byPrincipal.get(approverTarget)?.upper : null}
        onSaved={refreshAll}
      />
    </div>
  );
}
