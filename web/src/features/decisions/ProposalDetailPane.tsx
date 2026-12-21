// SPDX-License-Identifier: AGPL-3.0-only

import { useQueryClient } from "@tanstack/react-query";
import { DetailPaneFrame, KvGrid, StickyActionBar } from "@virca/ui/components";
import { useId, useState } from "react";
import { api } from "../../api/client";
import type { MeResponse } from "../../api/types";
import { Badge, StatePill } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle } from "../../components/ui/Card";
import { Dialog } from "../../components/ui/Dialog";
import { FieldError, Input, Label, Textarea } from "../../components/ui/Input";
import { useToast } from "../../components/ui/Toast";
import { BUTTON_LABELS } from "../../contracts";
import { when } from "../../lib/format";

export interface ProposalRecord {
  id: number;
  kind: string;
  payload: Record<string, unknown>;
  summary: string;
  reason: string;
  status: string;
  created_by: string;
  created_ms: number;
  decided_by: string;
  decided_ms: number;
  note: string;
  needs: string;
  can_decide: boolean;
}

export interface ProposalDetailPaneProps {
  proposal: ProposalRecord;
  me: MeResponse;
  onMutated?: () => void;
}

export function ProposalDetailPane({ proposal, me: _me, onMutated }: ProposalDetailPaneProps) {
  const qc = useQueryClient();
  const toast = useToast();
  const [note, setNote] = useState("");
  const [rejecting, setRejecting] = useState(false);
  const [reason, setReason] = useState("");
  const reasonId = useId();
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const isInvite = proposal.kind === "invite_user";
  const inviteUsername = typeof proposal.payload?.username === "string" ? proposal.payload.username : "the new user";

  async function refresh() {
    await Promise.all(
      [["decisions", "proposals"], ["governance"], ["overview"]].map((queryKey) => qc.invalidateQueries({ queryKey })),
    );
    onMutated?.();
  }

  async function handleApply() {
    if (isInvite && !password) {
      setErr(`Set a first password for ${inviteUsername}.`);
      return;
    }
    setBusy(true);
    setErr(null);
    try {
      await api.post(`/api/proposals/${proposal.id}/apply`, {
        note: note.trim(),
        password: isInvite ? password : "",
      });
      setNote("");
      setPassword("");
      toast.push("Proposal applied", "ok");
      await refresh();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Failed to apply proposal");
    } finally {
      setBusy(false);
    }
  }

  async function handleReject() {
    setBusy(true);
    setErr(null);
    try {
      await api.post(`/api/proposals/${proposal.id}/reject`, {
        note: reason.trim(),
      });
      setNote("");
      setRejecting(false);
      toast.push("Proposal rejected", "info");
      await refresh();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Failed to reject proposal");
    } finally {
      setBusy(false);
    }
  }

  const stickyBar =
    proposal.status === "pending" && proposal.can_decide ? (
      <div>
        {err && !rejecting && (
          <div className="px-6 py-1.5 bg-[var(--major-surface)] border-t border-[var(--major-line)]">
            <FieldError message={err} />
          </div>
        )}
        <StickyActionBar
          note={note}
          onNoteChange={setNote}
          notePlaceholder="Confirmation note (optional)"
          actions={
            <>
              <Button
                variant="danger"
                onClick={() => {
                  setErr(null);
                  setReason(note);
                  setRejecting(true);
                }}
                disabled={busy}
              >
                {BUTTON_LABELS.REJECT}
              </Button>
              <Button variant="primary" onClick={() => void handleApply()} disabled={busy}>
                Apply
              </Button>
            </>
          }
        />
        <Dialog
          open={rejecting}
          onOpenChange={(v) => {
            if (!busy) setRejecting(v);
          }}
          title="Reject proposal"
          description={proposal.summary}
          footer={
            <>
              <Button disabled={busy} onClick={() => setRejecting(false)}>
                Cancel
              </Button>
              <Button variant="danger" disabled={busy || !reason.trim()} onClick={() => void handleReject()}>
                {BUTTON_LABELS.REJECT}
              </Button>
            </>
          }
        >
          <Label htmlFor={reasonId}>Reason (sent to the proposer)</Label>
          <Textarea id={reasonId} value={reason} onChange={(e) => setReason(e.target.value)} required />
          <FieldError message={err} />
        </Dialog>
      </div>
    ) : undefined;

  return (
    <DetailPaneFrame testId="proposal-detail-pane" stickyBar={stickyBar}>
      <div className="space-y-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <Badge tone="accent" className="font-mono">
            {proposal.kind}
          </Badge>
          <Badge tone="neutral">Proposal #{proposal.id}</Badge>
          <StatePill state={proposal.status} />
        </div>
        <div>
          <h2 className="text-[19px] font-bold tracking-[-0.015em] text-[var(--ink-1)] m-0">{proposal.summary}</h2>
          <p className="mt-1 text-xs text-[var(--ink-3)] m-0">
            Proposed by <strong className="text-[var(--ink-2)]">{proposal.created_by}</strong> ·{" "}
            {when(proposal.created_ms)}
          </p>
        </div>
      </div>

      <KvGrid
        items={[
          { label: "Proposal Kind", value: proposal.kind },
          { label: "Requires Permission", value: proposal.needs },
          { label: "Status", value: proposal.status },
          { label: "Decision Access", value: proposal.can_decide ? "You can decide" : "Read-only" },
        ]}
      />

      <Card>
        <CardHeader>
          <CardTitle>Change Details</CardTitle>
        </CardHeader>
        <CardBody className="space-y-4">
          {proposal.reason && (
            <div className="rounded-[var(--r-md)] bg-[var(--bg-surface-2)] px-3 py-2.5 text-xs">
              <div className="text-[11px] font-semibold text-[var(--ink-3)] mb-1">Reason</div>
              <p className="m-0 whitespace-pre-wrap text-[var(--ink-1)]">{proposal.reason}</p>
            </div>
          )}

          <div>
            <div className="text-[11px] font-semibold text-[var(--ink-3)] mb-1">Payload</div>
            <pre className="m-0 rounded-[var(--r-md)] border border-[var(--line-default)] bg-[var(--bg-surface-2)] p-3 font-mono text-xs overflow-x-auto text-[var(--ink-1)]">
              {JSON.stringify(proposal.payload, null, 2)}
            </pre>
          </div>

          {proposal.status === "pending" && proposal.can_decide && isInvite && (
            <div>
              <Label htmlFor={`proposal-pw-${proposal.id}`}>First password for {inviteUsername}</Label>
              <Input
                id={`proposal-pw-${proposal.id}`}
                required
                type="password"
                autoComplete="new-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Set initial password"
                disabled={busy}
              />
            </div>
          )}

          {proposal.decided_by && (
            <div className="rounded-[var(--r-md)] border border-[var(--line-default)] bg-[var(--bg-surface-2)] px-3 py-2 text-xs flex flex-wrap items-center gap-2">
              <span className="text-[var(--ink-3)]">Decided by</span>
              <strong className="text-[var(--ink-1)]">{proposal.decided_by}</strong>
              <span className="text-[var(--ink-3)]">· {when(proposal.decided_ms)}</span>
              {proposal.note && <span className="text-[var(--ink-2)]">· {proposal.note}</span>}
            </div>
          )}

          {proposal.status === "pending" && !proposal.can_decide && (
            <p className="m-0 text-xs text-[var(--ink-3)] border-t border-[var(--line-subtle)] pt-3">
              Waiting for another user holding <span className="font-mono">{proposal.needs}</span> to confirm this
              change.
            </p>
          )}
        </CardBody>
      </Card>
    </DetailPaneFrame>
  );
}
