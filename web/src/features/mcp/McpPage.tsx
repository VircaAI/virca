// SPDX-License-Identifier: AGPL-3.0-only

import { AiApproverLink, aiApproverOn, useAiApprover } from "../../components/ai/AiApproverLink";
import { sessionHas } from "../../lib/session";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Clock, Copy, KeyRound, Plus, ShieldCheck, Trash2, X } from "lucide-react";
import { useMemo, useState } from "react";
import { api, appUrl } from "../../api/client";
import { PageLayout } from "../../components/layout/PageLayout";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../components/ui/Card";
import { ConfirmDialog, Dialog } from "../../components/ui/Dialog";
import { FieldError, Input, Label, Select } from "../../components/ui/Input";
import { useToast } from "../../components/ui/Toast";
import { ago, when } from "../../lib/format";
import type { RoutePageProps } from "../../router/routes";
import {
  ApproverCell,
  ApproverDialog,
  ExpiryBadge,
  splitRoles,
  TEMP_CHOICES,
  type ApproverPrincipal,
  type ApproversOverview,
  type McpTokenRecord,
  type RoleDef,
  type RolesResponse,
} from "../users/ApproverDialog";

interface CreatedTokenBanner {
  name: string;
  token: string;
}

export function McpPage({ me }: RoutePageProps) {
  const aiApprover = useAiApprover();
  const qc = useQueryClient();
  const toast = useToast();
  const canApprovers = me.permissions.includes("approvers.manage");
  const canManage = me.permissions.includes("tokens.manage");

  const [createdBanner, setCreatedBanner] = useState<CreatedTokenBanner | null>(null);
  const [copiedToken, setCopiedToken] = useState(false);
  const [copiedConfig, setCopiedConfig] = useState(false);

  // Create token dialog
  const [createOpen, setCreateOpen] = useState(false);
  const [newName, setNewName] = useState("");
  const [newRoles, setNewRoles] = useState<string[]>([]);
  const [newExpiry, setNewExpiry] = useState("0");
  const [createBusy, setCreateBusy] = useState(false);
  const [createErr, setCreateErr] = useState<string | null>(null);

  // Edit roles dialog
  const [editRolesToken, setEditRolesToken] = useState<McpTokenRecord | null>(null);
  const [editRolesSel, setEditRolesSel] = useState<string[]>([]);
  const [editRolesBusy, setEditRolesBusy] = useState(false);
  const [editRolesErr, setEditRolesErr] = useState<string | null>(null);

  // Edit expiry dialog
  const [editExpiryToken, setEditExpiryToken] = useState<McpTokenRecord | null>(null);
  const [editExpiryHours, setEditExpiryHours] = useState("8");
  const [editExpiryBusy, setEditExpiryBusy] = useState(false);
  const [editExpiryErr, setEditExpiryErr] = useState<string | null>(null);

  // Revoke confirm dialog
  const [revokeTarget, setRevokeTarget] = useState<McpTokenRecord | null>(null);
  const [revokeBusy, setRevokeBusy] = useState(false);
  // Revoked tokens are hidden unless asked for; a revoked one can be deleted when nothing refers to it.
  const [showRevoked, setShowRevoked] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<McpTokenRecord | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [deleteErr, setDeleteErr] = useState<string | null>(null);

  // Upper approver dialog
  const [approverTarget, setApproverTarget] = useState<string | null>(null);

  const tokensQ = useQuery({
    queryKey: ["governance", "mcp-tokens"],
    queryFn: () => api.get<{ tokens: McpTokenRecord[] }>("/api/mcp-tokens"),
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
    queryFn: () =>
      api
        .get<RolesResponse>("/api/roles")
        .catch(() => ({ roles: [] as RoleDef[], permissions: [] })),
  });

  const tokens = tokensQ.data?.tokens ?? [];
  const roles = rolesQ.data?.roles ?? [];
  const offRoles = new Set(roles.filter((r) => r.off).map((r) => r.name));

  const byPrincipal = useMemo(() => {
    const map = new Map<string, ApproverPrincipal>();
    for (const p of approversQ.data?.principals ?? []) {
      map.set(p.principal, p);
    }
    return map;
  }, [approversQ.data]);

  const endpointUrl = appUrl("/mcp");
  const exampleConfig = useMemo(
    () =>
      JSON.stringify(
        {
          mcpServers: {
            virca: {
              type: "http",
              url: endpointUrl,
              headers: { Authorization: "Bearer <token>" },
            },
          },
        },
        null,
        2,
      ),
    [endpointUrl],
  );

  function refreshAll() {
    void qc.invalidateQueries({ queryKey: ["governance", "mcp-tokens"] });
    void qc.invalidateQueries({ queryKey: ["governance", "approvers"] });
  }

  function copyText(text: string, onCopied: () => void) {
    if (navigator.clipboard?.writeText) {
      void navigator.clipboard.writeText(text).then(onCopied).catch(() => {});
    } else {
      onCopied();
    }
  }

  function openCreateDialog() {
    setNewName("");
    setNewRoles([]);
    setNewExpiry("0");
    setCreateErr(null);
    setCreateOpen(true);
  }

  function toggleNewRole(roleName: string) {
    setNewRoles((prev) => {
      const next = prev.includes(roleName)
        ? prev.filter((r) => r !== roleName)
        : [...prev, roleName];
      if (next.includes("ai-setup") && !prev.includes("ai-setup")) {
        setNewExpiry("24");
      }
      return next;
    });
  }

  async function handleCreateToken() {
    if (!newName.trim()) {
      setCreateErr("Token name is required.");
      return;
    }
    if (newRoles.length === 0) {
      setCreateErr("Select at least one role.");
      return;
    }
    setCreateBusy(true);
    setCreateErr(null);
    try {
      const res = await api.post<CreatedTokenBanner>("/api/mcp-tokens", {
        name: newName.trim(),
        role: newRoles.join(","),
        expires_hours: Number(newExpiry || 0),
      });
      setCreatedBanner(res);
      setCopiedToken(false);
      setCreateOpen(false);
      toast.push(`Token ${res.name} created.`, "ok");
      refreshAll();
    } catch (e) {
      setCreateErr(e instanceof Error ? e.message : "Failed to create token");
    } finally {
      setCreateBusy(false);
    }
  }

  async function handleSaveRoles() {
    if (!editRolesToken) return;
    setEditRolesBusy(true);
    setEditRolesErr(null);
    try {
      await api.put(`/api/mcp-tokens/${editRolesToken.id}/roles`, {
        role: editRolesSel.join(","),
      });
      toast.push(`Updated roles for ${editRolesToken.name}.`, "ok");
      setEditRolesToken(null);
      refreshAll();
    } catch (e) {
      setEditRolesErr(e instanceof Error ? e.message : "Failed to update roles");
    } finally {
      setEditRolesBusy(false);
    }
  }

  async function handleSaveExpiry() {
    if (!editExpiryToken) return;
    setEditExpiryBusy(true);
    setEditExpiryErr(null);
    try {
      await api.put(`/api/mcp-tokens/${editExpiryToken.id}/expiry`, {
        expires_hours: Number(editExpiryHours || 0),
      });
      toast.push(`Updated expiry for ${editExpiryToken.name}.`, "ok");
      setEditExpiryToken(null);
      refreshAll();
    } catch (e) {
      setEditExpiryErr(e instanceof Error ? e.message : "Failed to update expiry");
    } finally {
      setEditExpiryBusy(false);
    }
  }

  async function handleConfirmDelete() {
    if (!deleteTarget) return;
    setDeleteBusy(true);
    setDeleteErr(null);
    try {
      await api.del(`/api/mcp-tokens/${deleteTarget.id}`);
      toast.push(`Token ${deleteTarget.name} deleted.`, "ok");
      setDeleteTarget(null);
      refreshAll();
    } catch (e) {
      setDeleteErr(e instanceof Error ? e.message : "Failed to delete token");
    } finally {
      setDeleteBusy(false);
    }
  }

  async function handleConfirmRevoke() {
    if (!revokeTarget) return;
    setRevokeBusy(true);
    try {
      await api.post(`/api/mcp-tokens/${revokeTarget.id}/revoke`);
      toast.push(`Token ${revokeTarget.name} revoked.`, "ok");
      setRevokeTarget(null);
      refreshAll();
    } catch (e) {
      toast.push(e instanceof Error ? e.message : "Failed to revoke token", "error");
    } finally {
      setRevokeBusy(false);
    }
  }

  const now = Date.now();

  return (
    <PageLayout archetype="fluid" className="space-y-4">
      {/* One-time plaintext token banner */}
      {createdBanner && (
        <div
          role="status"
          className="rounded-xl border border-[var(--ok)] bg-[var(--ok-soft)] p-4 space-y-2"
        >
          <div className="flex items-start justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
              <KeyRound className="h-4 w-4 text-[var(--ok)]" />
              <span>Token created: {createdBanner.name}</span>
            </div>
            <button
              type="button"
              aria-label="Dismiss token banner"
              onClick={() => setCreatedBanner(null)}
              className="rounded p-1 text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
          <p className="text-xs text-[var(--text-secondary)] m-0">
            Copy this token now and put it in your AI tool config (
            <code className="font-mono">Authorization: Bearer &lt;token&gt;</code>). It is shown
            only once and cannot be retrieved again.
          </p>
          <div className="flex items-center gap-2 rounded-lg border border-[var(--border-default)] bg-[var(--bg-surface)] px-3 py-2">
            <code className="flex-1 font-mono text-xs break-all text-[var(--text-primary)]">
              {createdBanner.token}
            </code>
            <Button
              size="sm"
              variant="primary"
              onClick={() =>
                copyText(createdBanner.token, () => {
                  setCopiedToken(true);
                  toast.push("Token copied to clipboard.", "ok");
                })
              }
            >
              {copiedToken ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
              {copiedToken ? "Copied" : "Copy"}
            </Button>
          </div>
        </div>
      )}

      {/* MCP Endpoint & Config Card */}
      <Card className="virca-form">
        <CardHeader>
          <div>
            <CardTitle>MCP</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              AI tools connect here with a token. An operator token writes functions, ActionBooks,
              and ActionFlows and requests runs; a supervisor or ai-supervisor token decides others'
              requests routed to them by the approver chain.{" "}
              <a className="text-[var(--accent)] hover:underline" href="#users">Starter tokens</a> (ai_superman, ai_operman, ai_setman) are created
              with the starter accounts on the Users page.
            </p>
          </div>
          <Button variant="primary" size="sm" onClick={openCreateDialog}>
            <Plus className="h-3.5 w-3.5" />
            New token
          </Button>
        </CardHeader>
        <CardBody className="virca-stack virca-prose">
          <div>
            <Label>Endpoint (Streamable HTTP)</Label>
            <pre className="m-0 rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)] px-3 py-2 font-mono text-xs overflow-x-auto">
              {endpointUrl}
            </pre>
          </div>
          <div>
            <div className="flex items-center justify-between mb-1">
              <Label className="mb-0">Example client config</Label>
              <Button
                size="sm"
                variant="ghost"
                onClick={() =>
                  copyText(exampleConfig, () => {
                    setCopiedConfig(true);
                    window.setTimeout(() => setCopiedConfig(false), 1800);
                  })
                }
              >
                {copiedConfig ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                {copiedConfig ? "Copied" : "Copy config"}
              </Button>
            </div>
            <pre className="m-0 rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)] px-3 py-2 font-mono text-xs overflow-x-auto">
              {exampleConfig}
            </pre>
          </div>
        </CardBody>
      </Card>

      {/* Tokens Table Card */}
      <Card>
        <CardHeader>
          <div>
            <div className="flex flex-wrap items-center gap-3">
              <CardTitle>Tokens</CardTitle>
              {tokens.some((t) => t.revoked) && (
                <label className="inline-flex items-center gap-1.5 text-xs font-normal">
                  <input type="checkbox" checked={showRevoked} onChange={(e) => setShowRevoked(e.target.checked)} />
                  Show revoked ({tokens.filter((t) => t.revoked).length})
                </label>
              )}
            </div>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              A token starts with <code className="font-mono">vmcp_</code> and is shown only once.
              vserv keeps only its hash. Lost or leaked? Revoke it and create a new one.
            </p>
          </div>
        </CardHeader>
        <CardBody className="p-0">
          {tokensQ.isLoading ? (
            <div className="p-4 space-y-2">
              <Skeleton className="h-8 w-full" />
              <Skeleton className="h-8 w-full" />
            </div>
          ) : tokensQ.isError ? (
            <div className="p-4">
              <FieldError
                message={
                  tokensQ.error instanceof Error ? tokensQ.error.message : "Failed to load tokens."
                }
              />
            </div>
          ) : tokens.length === 0 ? (
            <div className="p-4">
              <EmptyState
                title="No MCP tokens yet"
                description="Create a token to connect Claude Code or another MCP client."
                action={
                  <Button variant="primary" size="sm" onClick={openCreateDialog}>
                    New token
                  </Button>
                }
              />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="virca-table">
                <thead>
                  <tr>
                    <th>Token name</th>
                    <th>Roles</th>
                    <th>Upper approver</th>
                    <th>Created</th>
                    <th>Last used</th>
                    <th>Status</th>
                    <th className="text-right">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {tokens.filter((t) => showRevoked || !t.revoked).map((t) => {
                    const tokenRoles = splitRoles(t.role);
                    const isSetup = tokenRoles.includes("ai-setup");
                    const isExpired = Boolean(t.expires_ms && t.expires_ms <= now);
                    return (
                      <tr key={t.id}>
                        <td className="font-semibold font-mono text-[var(--text-primary)]">
                          {t.name}
                          {!t.revoked && splitRoles(t.role).includes("ai-supervisor") && (
                            <AiApproverLink token={t.name} className="ml-2 text-xs font-normal text-[var(--accent)] hover:underline">
                              AI approver: {aiApproverOn(aiApprover, t.name) ? "on" : "off"}{sessionHas("settings.manage") ? " →" : ""}
                            </AiApproverLink>
                          )}
                        </td>
                        <td>
                          <div className="flex flex-wrap gap-1">
                            {tokenRoles.map((r) => (
                              <Badge key={r} tone={offRoles.has(r) ? "danger" : undefined}>
                                {offRoles.has(r) ? `${r} (off)` : r}
                              </Badge>
                            ))}
                          </div>
                        </td>
                        <td>
                          {t.revoked ? (
                            <span className="text-xs text-[var(--text-muted)]">—</span>
                          ) : (
                            <ApproverCell principal={byPrincipal.get(`mcp:${t.name}`)} />
                          )}
                        </td>
                        <td className="text-xs text-[var(--text-muted)]">
                          {t.owner ? (
                            <>
                              own token of <strong>{t.owner}</strong>
                            </>
                          ) : (
                            t.created_by
                          )}{" "}
                          {ago(t.created_ms)}
                        </td>
                        <td className="text-xs text-[var(--text-muted)]">{ago(t.last_used_ms)}</td>
                        <td>
                          <div className="flex flex-wrap items-center gap-1">
                            {t.revoked ? (
                              <Badge tone="danger">revoked</Badge>
                            ) : t.owner_inactive ? (
                              <span title={`${t.owner} is disabled or past their end date; the token is refused until they are active again`}>
                                <Badge tone="warn">owner inactive</Badge>
                              </span>
                            ) : !isExpired ? (
                              <Badge tone="ok">active</Badge>
                            ) : null}
                            {!t.revoked && <ExpiryBadge expiresMs={t.expires_ms} />}
                          </div>
                        </td>
                        <td>
                          {t.revoked && canManage && (
                            <Button size="sm" variant="ghost" onClick={() => { setDeleteErr(null); setDeleteTarget(t); }}
                              title={t.refs?.length ? `Still referred to: ${t.refs.join("; ")}` : undefined}>
                              <Trash2 className="h-3.5 w-3.5" />
                              Delete
                            </Button>
                          )}
                          {!t.revoked && (
                            <div className="flex justify-end flex-wrap gap-1">
                              <Button
                                size="sm"
                                variant="secondary"
                                onClick={() => {
                                  setEditRolesToken(t);
                                  setEditRolesSel(tokenRoles);
                                  setEditRolesErr(null);
                                }}
                              >
                                Roles
                              </Button>
                              {!isSetup && canApprovers && (
                                <Button
                                  size="sm"
                                  variant="secondary"
                                  onClick={() => setApproverTarget(`mcp:${t.name}`)}
                                >
                                  <ShieldCheck className="h-3.5 w-3.5" />
                                  Upper approver
                                </Button>
                              )}
                              <Button
                                size="sm"
                                variant="secondary"
                                onClick={() => {
                                  setEditExpiryToken(t);
                                  setEditExpiryHours("8");
                                  setEditExpiryErr(null);
                                }}
                              >
                                <Clock className="h-3.5 w-3.5" />
                                Temporary
                              </Button>
                              <Button
                                size="sm"
                                variant="danger"
                                onClick={() => setRevokeTarget(t)}
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                                Revoke
                              </Button>
                            </div>
                          )}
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

      {/* Create Token Dialog */}
      <Dialog
        open={createOpen}
        onOpenChange={setCreateOpen}
        title="New MCP token"
        description="Name is a label to tell tokens apart (a-z, 0-9, _). ai-setup tokens default to 24 hours."
        footer={
          <>
            <Button variant="secondary" onClick={() => setCreateOpen(false)} disabled={createBusy}>
              Cancel
            </Button>
            {newRoles.length === 0 && <span className="text-xs text-[var(--text-muted)]" data-testid="mcp-token-no-role">Select at least one role</span>}
            <Button variant="primary" onClick={() => void handleCreateToken()} disabled={createBusy || newRoles.length === 0}>
              {createBusy ? "Creating..." : "Create"}
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <div>
            <Label htmlFor="mcp-token-name">Token name</Label>
            <Input
              id="mcp-token-name"
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder="e.g. ai_operator"
              autoComplete="off"
            />
          </div>
          <div>
            <Label>Roles</Label>
            <p className="m-0 mb-1 text-xs" data-testid="mcp-token-selected">
              Selected: {newRoles.length ? <span className="font-mono">{newRoles.join(", ")}</span> : <span className="text-[var(--text-muted)]">none</span>}
            </p>
            <div className="max-h-44 overflow-y-auto rounded-lg border border-[var(--border-default)] p-2 space-y-1.5">
              {roles.map((r) => (
                <label key={r.name} className="flex items-start gap-2 text-xs cursor-pointer">
                  <input
                    type="checkbox"
                    checked={newRoles.includes(r.name)}
                    onChange={() => toggleNewRole(r.name)}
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
            <Label htmlFor="mcp-token-expiry">Temporary</Label>
            <Select
              id="mcp-token-expiry"
              value={newExpiry}
              onChange={(e) => setNewExpiry(e.target.value)}
            >
              {TEMP_CHOICES.map(([hours, label]) => (
                <option key={hours} value={String(hours)}>
                  {label}
                </option>
              ))}
            </Select>
            <p className="mt-1 text-[11px] text-[var(--text-muted)] m-0">
              ai-setup tokens are best made temporary for 24 hours; extend them when needed.
            </p>
          </div>
          <FieldError message={createErr} />
        </div>
      </Dialog>

      {/* Edit Token Roles Dialog */}
      <Dialog
        open={Boolean(editRolesToken)}
        onOpenChange={(v) => {
          if (!v) setEditRolesToken(null);
        }}
        title={editRolesToken ? `Roles of ${editRolesToken.name}` : "Edit roles"}
        footer={
          <>
            <Button
              variant="secondary"
              onClick={() => setEditRolesToken(null)}
              disabled={editRolesBusy}
            >
              Cancel
            </Button>
            <Button
              variant="primary"
              onClick={() => void handleSaveRoles()}
              disabled={editRolesBusy}
            >
              {editRolesBusy ? "Saving..." : "Save"}
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <div className="max-h-52 overflow-y-auto rounded-lg border border-[var(--border-default)] p-2 space-y-1.5">
            {roles.map((r) => (
              <label key={r.name} className="flex items-start gap-2 text-xs cursor-pointer">
                <input
                  type="checkbox"
                  checked={editRolesSel.includes(r.name)}
                  onChange={() =>
                    setEditRolesSel((prev) =>
                      prev.includes(r.name) ? prev.filter((x) => x !== r.name) : [...prev, r.name],
                    )
                  }
                  className="mt-0.5"
                />
                <span>
                  <strong className="text-[var(--text-primary)]">{r.name}</strong>{" "}
                  <span className="text-[var(--text-muted)]">{r.description}</span>
                </span>
              </label>
            ))}
          </div>
          <FieldError message={editRolesErr} />
        </div>
      </Dialog>

      {/* Edit Token Expiry Dialog */}
      <Dialog
        open={Boolean(editExpiryToken)}
        onOpenChange={(v) => {
          if (!v) setEditExpiryToken(null);
        }}
        title={editExpiryToken ? `Temporary: ${editExpiryToken.name}` : "Token expiry"}
        description={
          editExpiryToken?.expires_ms
            ? `${editExpiryToken.expires_ms <= Date.now() ? "Expired" : "Ends"} ${when(editExpiryToken.expires_ms)}. The token stops working at the end; it is not revoked.`
            : "No end now. The token stops working at the end; it is not revoked."
        }
        footer={
          <>
            <Button
              variant="secondary"
              onClick={() => setEditExpiryToken(null)}
              disabled={editExpiryBusy}
            >
              Cancel
            </Button>
            <Button
              variant="primary"
              onClick={() => void handleSaveExpiry()}
              disabled={editExpiryBusy}
            >
              {editExpiryBusy ? "Saving..." : "Save"}
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <div>
            <Label htmlFor="mcp-edit-expiry">From now</Label>
            <Select
              id="mcp-edit-expiry"
              value={editExpiryHours}
              onChange={(e) => setEditExpiryHours(e.target.value)}
            >
              {TEMP_CHOICES.map(([hours, label]) => (
                <option key={hours} value={String(hours)}>
                  {label}
                </option>
              ))}
            </Select>
          </div>
          <FieldError message={editExpiryErr} />
        </div>
      </Dialog>

      {/* Delete (revoked token) Dialog */}
      <Dialog
        open={Boolean(deleteTarget)}
        onOpenChange={(v) => {
          if (!v && !deleteBusy) {
            setDeleteTarget(null);
            setDeleteErr(null);
          }
        }}
        title={deleteTarget ? `Delete revoked token ${deleteTarget.name}?` : "Delete token?"}
        description={
          deleteTarget?.refs?.length
            ? `It cannot be deleted while something refers to it: ${deleteTarget.refs.join("; ")}.`
            : "The row is removed; the audit log, decisions and runs keep its name. Revoked tokens are also deleted automatically after the retention days (Settings → General)."
        }
        footer={
          <>
            <Button variant="secondary" disabled={deleteBusy} onClick={() => setDeleteTarget(null)}>Cancel</Button>
            <Button variant="danger" disabled={deleteBusy || Boolean(deleteTarget?.refs?.length)} onClick={() => void handleConfirmDelete()}>
              {deleteBusy ? "Deleting..." : "Delete token"}
            </Button>
          </>
        }
      >
        <FieldError message={deleteErr} />
      </Dialog>

      {/* Revoke Confirm Dialog */}
      <ConfirmDialog
        open={Boolean(revokeTarget)}
        onOpenChange={(v) => {
          if (!v && !revokeBusy) setRevokeTarget(null);
        }}
        title={revokeTarget ? `Revoke token ${revokeTarget.name}?` : "Revoke token?"}
        description="The AI tool using this token stops working immediately, its pending requests are canceled, and requests assigned only to it are reassigned. This cannot be undone."
        confirmLabel="Revoke token"
        confirmVariant="danger"
        busy={revokeBusy}
        onConfirm={handleConfirmRevoke}
      />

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
    </PageLayout>
  );
}
