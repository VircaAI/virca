// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { DetailPaneFrame, KvGrid, StickyActionBar } from "@virca/ui/components";
import { Plus } from "lucide-react";
import { useState } from "react";
import { api } from "../../api/client";
import type { MeResponse } from "../../api/types";
import { Badge, SeverityPill, StatePill } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../components/ui/Card";
import { Dialog } from "../../components/ui/Dialog";
import { FieldError, Input, Label, Select, Textarea } from "../../components/ui/Input";
import { useToast } from "../../components/ui/Toast";
import { when } from "../../lib/format";
import { navigate } from "../../router/hashRouter";

export interface FunctionNeed {
  requester: string;
  purpose: string;
  action_group: string;
  created_ms: number;
}

export interface FunctionRequestSummary {
  id: string;
  title: string;
  spec: string;
  os: string;
  severity: string;
  status: string;
  created_by: string;
  created_ms: number;
  claimed_by: string;
  claimed_ms: number;
  claim_expired?: boolean;
  note: string;
  function: string;
  updated_ms: number;
  needs: FunctionNeed[];
}

export interface FunctionRequestDetail extends FunctionRequestSummary {
  deploy_requests: Array<{
    id: string;
    name: string;
    os: string;
    version: number;
    action_group: string;
    status: string;
  }>;
}

interface DuplicateCandidate {
  type: "function" | "function_request";
  id?: string;
  title?: string;
  status?: string;
  file?: string;
  function?: string;
  description?: string;
  score: number;
}

export interface NewFunctionRequestDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onCreated?: (id: string) => void;
}

const OSES = ["linux", "darwin", "windows"] as const;
const SEVERITIES = ["normal", "minor", "warning", "major", "critical"] as const;

export function NewFunctionRequestDialog({ open, onOpenChange, onCreated }: NewFunctionRequestDialogProps) {
  const qc = useQueryClient();
  const toast = useToast();
  const [title, setTitle] = useState("");
  const [spec, setSpec] = useState("");
  const [os, setOs] = useState<string>("linux");
  const [severity, setSeverity] = useState<string>("normal");
  const [purpose, setPurpose] = useState("");
  const [actionGroup, setActionGroup] = useState("");
  const [duplicates, setDuplicates] = useState<DuplicateCandidate[] | null>(null);
  const [dupMessage, setDupMessage] = useState("");
  const [forceReason, setForceReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  function reset() {
    setTitle("");
    setSpec("");
    setOs("linux");
    setSeverity("normal");
    setPurpose("");
    setActionGroup("");
    setDuplicates(null);
    setDupMessage("");
    setForceReason("");
    setErr(null);
  }

  async function submit(forceNew: boolean) {
    if (!title.trim() || !spec.trim() || !purpose.trim()) {
      setErr("Title, spec, and purpose are required.");
      return;
    }
    if (forceNew && !forceReason.trim()) {
      setErr("Explain why this differs from the similar items.");
      return;
    }
    setBusy(true);
    setErr(null);
    try {
      const res = await api.post<{
        status: string;
        id?: string;
        candidates?: DuplicateCandidate[];
        message?: string;
      }>("/api/function-requests", {
        title: title.trim(),
        spec: spec.trim(),
        os,
        severity,
        purpose: purpose.trim(),
        action_group: actionGroup.trim(),
        force_new: forceNew,
        force_reason: forceReason.trim(),
      });
      if (res.status === "possible_duplicates") {
        setDuplicates(res.candidates || []);
        setDupMessage(res.message || "Similar functions or requests already exist.");
        return;
      }
      toast.push("Function request created", "ok");
      await qc.invalidateQueries({ queryKey: ["decisions", "function-requests"] });
      reset();
      onOpenChange(false);
      if (res.id) onCreated?.(res.id);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Failed to create function request");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next) reset();
        onOpenChange(next);
      }}
      title="New Function Request"
      description="Describe a capability needed by an ActionBook. vserv checks deployed functions and open requests for duplicates."
      footer={
        <>
          <Button variant="secondary" onClick={() => onOpenChange(false)} disabled={busy}>
            Cancel
          </Button>
          {duplicates ? (
            <Button variant="primary" onClick={() => void submit(true)} disabled={busy}>
              {busy ? "Creating..." : "Create anyway"}
            </Button>
          ) : (
            <Button variant="primary" onClick={() => void submit(false)} disabled={busy}>
              {busy ? "Submitting..." : "Create request"}
            </Button>
          )}
        </>
      }
    >
      <div className="space-y-3">
        <div>
          <Label htmlFor="fr-title">Capability</Label>
          <Input
            id="fr-title"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="e.g. MySQL replica lag in seconds"
          />
        </div>
        <div>
          <Label htmlFor="fr-spec">Spec</Label>
          <Textarea
            id="fr-spec"
            rows={3}
            value={spec}
            onChange={(e) => setSpec(e.target.value)}
            placeholder="Inputs, output shape, OS behavior"
          />
        </div>
        <div className="grid grid-cols-2 gap-3">
          <div>
            <Label htmlFor="fr-os">OS</Label>
            <Select id="fr-os" value={os} onChange={(e) => setOs(e.target.value)}>
              {OSES.map((o) => (
                <option key={o} value={o}>
                  {o}
                </option>
              ))}
            </Select>
          </div>
          <div>
            <Label htmlFor="fr-sev">Expected severity</Label>
            <Select id="fr-sev" value={severity} onChange={(e) => setSeverity(e.target.value)}>
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </Select>
          </div>
        </div>
        <div>
          <Label htmlFor="fr-purpose">Purpose</Label>
          <Textarea
            id="fr-purpose"
            rows={2}
            value={purpose}
            onChange={(e) => setPurpose(e.target.value)}
            placeholder="The ActionBook you need and why"
          />
        </div>
        <div>
          <Label htmlFor="fr-group">Action group (optional)</Label>
          <Input
            id="fr-group"
            value={actionGroup}
            onChange={(e) => setActionGroup(e.target.value)}
            placeholder="e.g. db-prod-linux"
          />
        </div>

        {duplicates && (
          <div className="rounded-[var(--r-md)] border border-[var(--warn-border)] bg-[var(--warn-surface)] p-3 space-y-2 text-xs">
            <div className="font-semibold text-[var(--warn-ink)]">Similar functions or requests found</div>
            <p className="m-0 text-[var(--ink-2)]">{dupMessage}</p>
            <ul className="m-0 pl-4 space-y-1">
              {duplicates.map((c, idx) => (
                <li key={idx}>
                  {c.type === "function" ? (
                    <span>
                      function <strong className="font-mono">{c.file}.{c.function}</strong>{" "}
                      {c.description && <span className="text-[var(--ink-3)]">— {c.description}</span>}
                    </span>
                  ) : (
                    <span>
                      request{" "}
                      <button
                        type="button"
                        className="underline text-[var(--accent-ink)] cursor-pointer bg-transparent border-0 p-0 text-xs"
                        onClick={() => {
                          onOpenChange(false);
                          if (c.id) navigate(`#requests/function/${encodeURIComponent(c.id)}`);
                        }}
                      >
                        {c.title}
                      </button>{" "}
                      ({c.status})
                    </span>
                  )}
                </li>
              ))}
            </ul>
            <div>
              <Label htmlFor="fr-force-reason">Why this request is different</Label>
              <Input
                id="fr-force-reason"
                value={forceReason}
                onChange={(e) => setForceReason(e.target.value)}
                placeholder="Explain why existing items do not fit"
              />
            </div>
          </div>
        )}

        <FieldError message={err} />
      </div>
    </Dialog>
  );
}

export interface FunctionRequestPaneProps {
  id: string;
  me: MeResponse;
  onMutated?: () => void;
  onCreated?: (id: string) => void;
}

export function FunctionRequestPane({ id, me, onMutated, onCreated }: FunctionRequestPaneProps) {
  const qc = useQueryClient();
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [needOpen, setNeedOpen] = useState(false);
  const [needPurpose, setNeedPurpose] = useState("");
  const [needGroup, setNeedGroup] = useState("");
  const [declineOpen, setDeclineOpen] = useState(false);
  const [declineNote, setDeclineNote] = useState("");
  const [newOpen, setNewOpen] = useState(false);

  const query = useQuery({
    queryKey: ["function-request", id],
    queryFn: () => api.get<FunctionRequestDetail>(`/api/function-requests/${encodeURIComponent(id)}`),
  });

  if (query.isLoading) {
    return (
      <DetailPaneFrame>
        <Skeleton className="h-28 w-full rounded-[var(--r-lg)]" />
        <Skeleton className="h-40 w-full rounded-[var(--r-lg)]" />
      </DetailPaneFrame>
    );
  }

  if (query.isError || !query.data) {
    return (
      <DetailPaneFrame>
        <EmptyState
          title="Could not load function request"
          description={query.error instanceof Error ? query.error.message : "Unknown error"}
          action={<Button onClick={() => void query.refetch()}>Retry</Button>}
        />
      </DetailPaneFrame>
    );
  }

  const f = query.data;
  const canWrite = me.permissions.includes("function.write");
  const isOpenOrClaimed = f.status === "open" || f.status === "claimed";
  const canClaim = canWrite && f.status === "open";
  const canAddNeed = canWrite && isOpenOrClaimed;
  const canDecline =
    isOpenOrClaimed &&
    (me.permissions.includes("function_request.decline") || (canWrite && f.status === "claimed" && f.claimed_by === me.username));

  async function refresh() {
    await qc.invalidateQueries({ queryKey: ["function-request", id] });
    await qc.invalidateQueries({ queryKey: ["decisions", "function-requests"] });
    onMutated?.();
  }

  async function handleClaim() {
    setBusy(true);
    setErr(null);
    try {
      await api.post(`/api/function-requests/${encodeURIComponent(id)}/claim`);
      toast.push("Claimed function request", "ok");
      await refresh();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Claim failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleAddNeed() {
    if (!needPurpose.trim()) {
      setErr("Purpose is required.");
      return;
    }
    setBusy(true);
    setErr(null);
    try {
      await api.post(`/api/function-requests/${encodeURIComponent(id)}/need`, {
        purpose: needPurpose.trim(),
        action_group: needGroup.trim(),
      });
      setNeedPurpose("");
      setNeedGroup("");
      setNeedOpen(false);
      toast.push("Added need to function request", "ok");
      await refresh();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Failed to add need");
    } finally {
      setBusy(false);
    }
  }

  async function handleDecline() {
    if (!declineNote.trim()) {
      setErr("A reason is required to decline.");
      return;
    }
    setBusy(true);
    setErr(null);
    try {
      await api.post(`/api/function-requests/${encodeURIComponent(id)}/decline`, {
        note: declineNote.trim(),
      });
      setDeclineNote("");
      setDeclineOpen(false);
      toast.push("Function request declined", "info");
      await refresh();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Decline failed");
    } finally {
      setBusy(false);
    }
  }

  const stickyBar =
    canClaim || canAddNeed || canDecline ? (
      <div>
        {err && (
          <div className="px-6 py-1.5 bg-[var(--major-surface)] border-t border-[var(--major-line)]">
            <FieldError message={err} />
          </div>
        )}
        <StickyActionBar
          actions={
            <>
              {canAddNeed && (
                <Button
                  variant="secondary"
                  onClick={() => {
                    setErr(null);
                    setNeedOpen(true);
                  }}
                  disabled={busy}
                >
                  I need this too
                </Button>
              )}
              {canDecline && (
                <Button
                  variant="danger"
                  onClick={() => {
                    setErr(null);
                    setDeclineOpen(true);
                  }}
                  disabled={busy}
                >
                  Decline
                </Button>
              )}
              {canClaim && (
                <Button variant="primary" onClick={() => void handleClaim()} disabled={busy}>
                  Claim
                </Button>
              )}
            </>
          }
        />
      </div>
    ) : undefined;

  return (
    <DetailPaneFrame testId="function-request-pane" stickyBar={stickyBar}>
      <div className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 flex-wrap">
            <SeverityPill severity={f.severity} />
            <Badge tone="neutral">Function Request</Badge>
            <Badge tone="neutral">{f.os}</Badge>
            <StatePill state={f.status} />
          </div>
          {canWrite && (
            <Button size="sm" variant="secondary" onClick={() => setNewOpen(true)}>
              <Plus className="h-3.5 w-3.5" />
              New request
            </Button>
          )}
        </div>
        <div>
          <h2 className="text-[19px] font-bold tracking-[-0.015em] text-[var(--ink-1)] m-0">{f.title}</h2>
          <p className="mt-1 text-xs text-[var(--ink-3)] m-0">
            By <strong className="text-[var(--ink-2)]">{f.created_by}</strong> · {when(f.created_ms)}
          </p>
        </div>
      </div>

      <KvGrid
        items={[
          { label: "Target OS", value: f.os },
          { label: "Status", value: f.status },
          {
            label: "Claimed By",
            value: f.claimed_by ? `${f.claimed_by}${f.claim_expired ? " (expired)" : ""}` : "Unclaimed",
          },
          { label: "Requester Needs", value: `${f.needs.length} need(s)` },
        ]}
      />

      <Card>
        <CardHeader>
          <CardTitle>Specification</CardTitle>
        </CardHeader>
        <CardBody className="space-y-3 text-xs">
          <p className="m-0 rounded-[var(--r-md)] bg-[var(--bg-surface-2)] p-3 whitespace-pre-wrap text-[var(--ink-1)]">
            {f.spec}
          </p>
          {f.note && (
            <div className="text-[var(--ink-2)]">
              <strong className="text-[var(--ink-1)]">Note:</strong> {f.note}
            </div>
          )}
          {f.function && (
            <div className="rounded-[var(--r-md)] border border-[var(--ok-border)] bg-[var(--ok-soft)] px-3 py-2">
              Fulfilled by function file{" "}
              <button
                type="button"
                className="font-mono font-semibold text-[var(--accent-ink)] underline bg-transparent border-0 p-0 cursor-pointer"
                onClick={() => navigate(`#functions/${encodeURIComponent(f.os)}/${encodeURIComponent(f.function)}`)}
              >
                {f.os}/{f.function}
              </button>
              .
            </div>
          )}
        </CardBody>
      </Card>

      {/* Needs */}
      <Card>
        <CardHeader>
          <CardTitle>Needed For ({f.needs.length})</CardTitle>
        </CardHeader>
        <CardBody className="p-0">
          {f.needs.length === 0 ? (
            <div className="p-4 text-xs text-[var(--ink-3)]">No needs recorded.</div>
          ) : (
            <div className="overflow-x-auto">
              <table className="virca-table">
                <thead>
                  <tr>
                    <th>Requester</th>
                    <th>Purpose</th>
                    <th>Action Group</th>
                    <th>When</th>
                  </tr>
                </thead>
                <tbody>
                  {f.needs.map((n, i) => (
                    <tr key={`${n.requester}-${n.created_ms}-${i}`}>
                      <td className="font-medium">{n.requester}</td>
                      <td className="whitespace-pre-wrap">{n.purpose}</td>
                      <td className="font-mono text-[var(--ink-2)]">{n.action_group || "—"}</td>
                      <td className="text-xs text-[var(--ink-3)] whitespace-nowrap">{when(n.created_ms)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardBody>
      </Card>

      {/* Related Deploy Requests */}
      <Card>
        <CardHeader>
          <CardTitle>Deploy Requests ({f.deploy_requests?.length ?? 0})</CardTitle>
        </CardHeader>
        <CardBody className="p-0">
          {!f.deploy_requests || f.deploy_requests.length === 0 ? (
            <div className="p-4 text-xs text-[var(--ink-3)]">No deploy requests linked yet.</div>
          ) : (
            <div className="overflow-x-auto">
              <table className="virca-table">
                <thead>
                  <tr>
                    <th>Function Version</th>
                    <th>Group</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {f.deploy_requests.map((dr) => (
                    <tr
                      key={dr.id}
                      className="cursor-pointer hover:bg-[var(--bg-hover)]"
                      onClick={() => navigate(`#requests/deploy/${encodeURIComponent(dr.id)}`)}
                    >
                      <td className="font-mono text-[var(--accent-ink)]">
                        {dr.name} v{dr.version}
                      </td>
                      <td>{dr.action_group}</td>
                      <td>
                        <StatePill state={dr.status} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardBody>
      </Card>

      {/* Add Need Dialog */}
      <Dialog
        open={needOpen}
        onOpenChange={setNeedOpen}
        title="I need this too"
        description="Record your use case on this existing function request."
        footer={
          <>
            <Button variant="secondary" onClick={() => setNeedOpen(false)} disabled={busy}>
              Cancel
            </Button>
            <Button variant="primary" onClick={() => void handleAddNeed()} disabled={busy}>
              {busy ? "Saving..." : "Add need"}
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <div>
            <Label htmlFor="need-purpose">Purpose</Label>
            <Textarea
              id="need-purpose"
              rows={3}
              value={needPurpose}
              onChange={(e) => setNeedPurpose(e.target.value)}
              placeholder="Explain the ActionBook or incident where you need this function"
            />
          </div>
          <div>
            <Label htmlFor="need-group">Action group (optional)</Label>
            <Input
              id="need-group"
              value={needGroup}
              onChange={(e) => setNeedGroup(e.target.value)}
              placeholder="e.g. app-prod-linux"
            />
          </div>
          <FieldError message={err} />
        </div>
      </Dialog>

      {/* Decline Dialog */}
      <Dialog
        open={declineOpen}
        onOpenChange={setDeclineOpen}
        title="Decline Function Request"
        description="Provide a clear reason for declining this request."
        footer={
          <>
            <Button variant="secondary" onClick={() => setDeclineOpen(false)} disabled={busy}>
              Cancel
            </Button>
            <Button variant="danger" onClick={() => void handleDecline()} disabled={busy}>
              {busy ? "Declining..." : "Decline"}
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <div>
            <Label htmlFor="decline-reason">Reason</Label>
            <Input
              id="decline-reason"
              value={declineNote}
              onChange={(e) => setDeclineNote(e.target.value)}
              placeholder="Why this function will not be added"
            />
          </div>
          <FieldError message={err} />
        </div>
      </Dialog>

      <NewFunctionRequestDialog
        open={newOpen}
        onOpenChange={setNewOpen}
        onCreated={(newId) => {
          onMutated?.();
          onCreated?.(newId);
        }}
      />
    </DetailPaneFrame>
  );
}
