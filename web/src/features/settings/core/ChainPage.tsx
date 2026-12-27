// SPDX-License-Identifier: AGPL-3.0-only

import type { RoutePageProps } from "../../../router/routes";
import { PageLayout } from "../../../components/layout/PageLayout";
import { AiApproverLink, aiApproverOn, useAiApprover } from "../../../components/ai/AiApproverLink";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ShieldCheck } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { api } from "../../../api/client";
import type { MeResponse } from "../../../api/types";
import { Badge } from "../../../components/ui/Badge";
import { Button } from "../../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, Skeleton } from "../../../components/ui/Card";
import { FieldError, Input, Label } from "../../../components/ui/Input";
import { useToast } from "../../../components/ui/Toast";
import { navigate } from "../../../router/hashRouter";
import {
  ApproverCell,
  ApproverDialog,
  computeApproverChoices,
  type ApproverPrincipal,
  type ApproversOverview,
  type McpTokenRecord,
  type RolesResponse,
  type UserRecord,
} from "../../users/ApproverDialog";

export function ChainPage({ me }: { me: MeResponse }) {
  const aiApprover = useAiApprover();
  const qc = useQueryClient();
  const toast = useToast();
  const canEdit = me.permissions.includes("approvers.manage");

  const [editingPrincipal, setEditingPrincipal] = useState<string | null>(null);
  const [selectedDefaults, setSelectedDefaults] = useState<string[]>([]);
  const [defaultBusy, setDefaultBusy] = useState(false);
  const [defaultErr, setDefaultErr] = useState<string | null>(null);

  const approversQ = useQuery({
    queryKey: ["governance", "approvers"],
    queryFn: () => api.get<ApproversOverview>("/api/approvers"),
  });

  const rolesQ = useQuery({
    queryKey: ["governance", "roles"],
    queryFn: () => api.get<RolesResponse>("/api/roles"),
  });

  const usersQ = useQuery({
    queryKey: ["governance", "users"],
    queryFn: () => api.get<UserRecord[]>("/api/users").catch(() => [] as UserRecord[]),
  });

  const tokensQ = useQuery({
    queryKey: ["governance", "mcp-tokens"],
    queryFn: () =>
      api
        .get<{ tokens: McpTokenRecord[] }>("/api/mcp-tokens")
        .catch(() => ({ tokens: [] as McpTokenRecord[] })),
  });

  useEffect(() => {
    if (approversQ.data?.default_approvers) {
      setSelectedDefaults(approversQ.data.default_approvers);
    }
  }, [approversQ.data]);

  const ov = approversQ.data;
  const roles = rolesQ.data?.roles ?? [];

  const byPrincipal = useMemo(() => {
    const map = new Map<string, ApproverPrincipal>();
    for (const p of ov?.principals ?? []) {
      map.set(p.principal, p);
    }
    return map;
  }, [ov]);

  const decidingHolders = useMemo(() => {
    const decRoles = roles
      .filter((r) => r.permissions.includes("run.approve") && r.decide_max)
      .map((r) => r.name);
    return decRoles.map((r) => {
      const holders = (ov?.principals ?? []).filter((p) => (p.roles || []).includes(r));
      return {
        role: r,
        people: holders.filter((p) => p.kind === "user").length,
        tokens: holders.filter((p) => p.kind === "token").length,
      };
    });
  }, [roles, ov]);

  const mixedRoles = decidingHolders.filter((h) => h.role !== "admin" && h.people > 0 && h.tokens > 0);

  const defaultChoices = useMemo(() => {
    const computed = computeApproverChoices(
      usersQ.data ?? [],
      tokensQ.data?.tokens ?? [],
      roles,
      true,
    ).map((c) => c.name);
    return Array.from(new Set([...computed, ...(ov?.default_approvers ?? [])]));
  }, [usersQ.data, tokensQ.data, roles, ov]);

  function refresh() {
    void qc.invalidateQueries({ queryKey: ["governance", "approvers"] });
    void qc.invalidateQueries({ queryKey: ["governance", "settings"] });
  }

  async function handleSaveDefaults() {
    setDefaultBusy(true);
    setDefaultErr(null);
    try {
      await api.post("/api/approvers/default", { default_approvers: selectedDefaults });
      toast.push("Default approvers saved.", "ok");
      refresh();
    } catch (e) {
      setDefaultErr(e instanceof Error ? e.message : "Failed to save default approvers");
    } finally {
      setDefaultBusy(false);
    }
  }

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Approver chain</CardTitle>
            <a className="text-xs text-[var(--accent)]" href="#help/approval">How approval works</a>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              Each person and AI token has one upper approver. A run above the requester's level goes up this chain to
              the first approver whose level (on{" "}
              <button
                type="button"
                onClick={() => navigate("roles")}
                className="text-[var(--accent)] hover:underline cursor-pointer"
              >
                Roles and permissions
              </button>
              , for the run's action groups) covers it; one decision ends it. When the chain runs out, the default
              approvers decide ({(ov?.default_approvers ?? ["role:admin"]).join(", ")}). A request that waits too long
              passes on to the next upper approver (step timeout below).
            </p>
          </div>
        </CardHeader>
        <CardBody className="p-0">
          {approversQ.isLoading ? (
            <div className="p-4 space-y-2">
              <Skeleton className="h-8 w-full" />
              <Skeleton className="h-8 w-full" />
            </div>
          ) : approversQ.isError ? (
            <div className="p-4">
              <FieldError
                message={
                  approversQ.error instanceof Error
                    ? approversQ.error.message
                    : "Failed to load approver chain."
                }
              />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="virca-table">
                <thead>
                  <tr>
                    <th>Who</th>
                    <th>Roles</th>
                    <th>Upper approver</th>
                    <th>Chain</th>
                    <th className="text-right">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {(ov?.principals ?? []).map((p) => {
                    const isSetupToken =
                      p.kind === "token" && (p.roles || []).includes("ai-setup");
                    return (
                      <tr key={p.principal}>
                        <td>
                          <div className="flex items-center gap-1.5">
                            <span className="font-semibold text-xs text-[var(--text-primary)]">
                              {p.principal}
                            </span>
                            <Badge tone={p.kind === "token" ? "accent" : "neutral"}>
                              {p.kind === "token" ? "AI token" : "person"}
                            </Badge>
                          </div>
                        </td>
                        <td>
                          <div className="flex flex-wrap gap-1">
                            {(p.roles || []).map((r) => (
                              <Badge key={r}>{r}</Badge>
                            ))}
                          </div>
                        </td>
                        <td>
                          <ApproverCell principal={p} />
                          {p.upper?.startsWith("mcp:") && aiApproverOn(aiApprover, p.upper) !== undefined && (
                            <p className="m-0 mt-1 text-xs text-[var(--text-muted)]" data-testid="chain-ai-approver-note">
                              Decides as an AI approver ({aiApproverOn(aiApprover, p.upper) ? "on" : "off"}) →{" "}
                              <AiApproverLink token={p.upper.slice(4)}>{p.upper.slice(4)}</AiApproverLink>
                            </p>
                          )}
                          {p.upper?.startsWith("mcp:") && aiApprover && aiApproverOn(aiApprover, p.upper) === undefined && (
                            <p className="m-0 mt-1 text-xs text-[var(--text-muted)]">
                              An AI token decides only when it has the ai-supervisor role and its{" "}
                              <AiApproverLink>AI approver</AiApproverLink> is on.
                            </p>
                          )}
                        </td>
                        <td className="text-xs text-[var(--text-muted)]">
                          {p.chain.length > 0
                            ? p.chain
                                .map((c) => {
                                  const kind = byPrincipal.get(c)?.kind;
                                  return `${c}${kind === "token" ? " (AI)" : ""}`;
                                })
                                .join(" → ")
                            : "default approvers"}
                        </td>
                        <td className="text-right">
                          {canEdit && !isSetupToken && (
                            <Button
                              size="sm"
                              variant="secondary"
                              onClick={() => setEditingPrincipal(p.principal)}
                            >
                              <ShieldCheck className="h-3.5 w-3.5" />
                              Change
                            </Button>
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

      <Card>
        <CardHeader>
          <div>
            <CardTitle>Default approvers</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              Take a step when a requester has no upper approver or the chain runs out. If none of
              these can decide, admins do.
            </p>
          </div>
        </CardHeader>
        <CardBody className="space-y-3">
          <div className="max-h-48 overflow-y-auto rounded-lg border border-[var(--border-default)] p-2.5 space-y-1.5">
            {defaultChoices.map((entry) => (
              <label key={entry} className="flex items-center gap-2 text-xs cursor-pointer">
                <input
                  type="checkbox"
                  checked={selectedDefaults.includes(entry)}
                  disabled={!canEdit}
                  onChange={() =>
                    setSelectedDefaults((prev) =>
                      prev.includes(entry) ? prev.filter((x) => x !== entry) : [...prev, entry],
                    )
                  }
                />
                <span className="font-medium text-[var(--text-primary)]">
                  {entry.startsWith("role:") ? `Everyone with role ${entry.slice(5)}` : entry}
                </span>
              </label>
            ))}
          </div>
          <FieldError message={defaultErr} />
          {canEdit && (
            <Button
              variant="primary"
              size="sm"
              onClick={() => void handleSaveDefaults()}
              disabled={defaultBusy}
            >
              {defaultBusy ? "Saving..." : "Save default approvers"}
            </Button>
          )}
        </CardBody>
      </Card>

      <Card>
        <CardHeader>
          <div>
            <CardTitle>Who holds the deciding roles</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              A request goes to the first approver up the chain whose role level covers it. Give people{" "}
              <strong>supervisor</strong> and AI tokens <strong>ai-supervisor</strong>.
            </p>
          </div>
        </CardHeader>
        <CardBody className="space-y-2 p-0">
          <table className="virca-table">
            <thead>
              <tr>
                <th>Role</th>
                <th>People</th>
                <th>AI tokens</th>
              </tr>
            </thead>
            <tbody>
              {decidingHolders.map((h) => (
                <tr key={h.role}>
                  <td className="font-semibold">{h.role}</td>
                  <td>{h.people}</td>
                  <td>
                    <span className="inline-flex items-center gap-1.5">
                      {h.tokens}
                      {h.role !== "admin" && h.people > 0 && h.tokens > 0 && (
                        <Badge tone="warn">mixed</Badge>
                      )}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {mixedRoles.length > 0 && (
            <p className="px-4 pb-3 text-xs text-[var(--danger)] m-0">
              {mixedRoles.map((h) => h.role).join(", ")}: held by both people and AI tokens. Check
              whether this is intended.
            </p>
          )}
        </CardBody>
      </Card>

      <StepTimeoutCard me={me} />

      <ApproverDialog
        open={Boolean(editingPrincipal)}
        onOpenChange={(v) => {
          if (!v) setEditingPrincipal(null);
        }}
        principal={editingPrincipal}
        currentUpper={editingPrincipal ? byPrincipal.get(editingPrincipal)?.upper : null}
        onSaved={refresh}
      />
    </div>
  );
}

/** The page on its own screen (Admin → Approvals setup). */
export function ChainView({ me }: RoutePageProps) {
  return (
    <PageLayout archetype="fluid">
      <ChainPage me={me} />
    </PageLayout>
  );
}

/** The step timeout: a request that waits longer passes on up the chain (approvers.manage or settings.manage). */
function StepTimeoutCard({ me }: { me: MeResponse }) {
  const qc = useQueryClient();
  const toast = useToast();
  const canEdit = me.permissions.includes("approvers.manage") || me.permissions.includes("settings.manage");
  const q = useQuery({
    queryKey: ["settings"],
    queryFn: () => api.get<{ approval_step_timeout_min?: number }>("/api/settings"),
  });
  const [value, setValue] = useState("60");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    if (q.data) setValue(String(q.data.approval_step_timeout_min ?? 60));
  }, [q.data]);
  async function save() {
    setBusy(true);
    setError(null);
    try {
      await api.put("/api/settings", { approval_step_timeout_min: Number(value) });
      void qc.invalidateQueries({ queryKey: ["settings"] });
      toast.push("Step timeout saved.", "ok");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Save failed.");
    } finally {
      setBusy(false);
    }
  }
  return (
    <Card data-testid="step-timeout">
      <CardHeader>
        <CardTitle>Step timeout</CardTitle>
      </CardHeader>
      <CardBody className="space-y-2">
        <div className="flex flex-wrap items-end gap-2">
          <div className="w-56">
            <Label htmlFor="chain-step-timeout">Pass a request on after (minutes, 0 = never)</Label>
            <Input
              id="chain-step-timeout"
              type="number"
              min={0}
              max={10080}
              value={value}
              disabled={!canEdit}
              onChange={(e) => setValue(e.target.value)}
            />
          </div>
          {canEdit && (
            <Button variant="primary" onClick={() => void save()} disabled={busy}>
              {busy ? "Saving..." : "Save"}
            </Button>
          )}
        </div>
        <p className="m-0 text-xs text-[var(--text-muted)]">
          A request that waits longer than this with no decision passes to its approvers' upper approver (or the
          default approvers), for people and AI tokens alike, and the request records why; with nobody to pass to, it
          stays and approval.stuck is sent.
        </p>
        <FieldError message={error ?? undefined} />
      </CardBody>
    </Card>
  );
}
