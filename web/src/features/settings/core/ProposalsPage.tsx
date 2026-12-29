// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "../../../api/client";
import type { MeResponse } from "../../../api/types";
import { StatePill } from "../../../components/ui/Badge";
import { Button } from "../../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../../components/ui/Card";
import { Dialog } from "../../../components/ui/Dialog";
import { FieldError, Input, Label } from "../../../components/ui/Input";
import { useToast } from "../../../components/ui/Toast";
import { ago } from "../../../lib/format";

import type { ProposalRecord } from "../../decisions/ProposalDetailPane";
export function ProposalsPage(_props: { me: MeResponse }) {
  const qc = useQueryClient();
  const toast = useToast();

  const [applyTarget, setApplyTarget] = useState<ProposalRecord | null>(null);
  const [applyPassword, setApplyPassword] = useState("");
  const [applyNote, setApplyNote] = useState("");
  const [applyBusy, setApplyBusy] = useState(false);
  const [applyErr, setApplyErr] = useState<string | null>(null);

  const [rejectTarget, setRejectTarget] = useState<ProposalRecord | null>(null);
  const [rejectNote, setRejectNote] = useState("");
  const [rejectBusy, setRejectBusy] = useState(false);
  const [rejectErr, setRejectErr] = useState<string | null>(null);

  const proposalsQ = useQuery({
    queryKey: ["governance", "proposals"],
    queryFn: () => api.get<{ proposals: ProposalRecord[] }>("/api/proposals"),
  });

  const proposals = proposalsQ.data?.proposals ?? [];
  const pending = proposals.filter((p) => p.status === "pending");
  const decided = proposals.filter((p) => p.status !== "pending");

  async function handleApply() {
    if (!applyTarget) return;
    if (applyTarget.kind === "invite_user" && !applyPassword) {
      setApplyErr("Set a first password.");
      return;
    }
    setApplyBusy(true);
    setApplyErr(null);
    try {
      await api.post(`/api/proposals/${applyTarget.id}/apply`, {
        note: applyNote,
        password: applyTarget.kind === "invite_user" ? applyPassword : "",
      });
      toast.push(`Proposal #${applyTarget.id} applied.`, "ok");
      setApplyPassword("");
      setApplyTarget(null);
      void qc.invalidateQueries({ queryKey: ["governance"] });
      void qc.invalidateQueries({ queryKey: ["decisions", "proposals"] });
      void qc.invalidateQueries({ queryKey: ["overview"] });
    } catch (e) {
      setApplyErr(e instanceof Error ? e.message : "Failed to apply proposal");
    } finally {
      setApplyBusy(false);
    }
  }

  async function handleReject() {
    if (!rejectTarget) return;
    setRejectBusy(true);
    setRejectErr(null);
    try {
      await api.post(`/api/proposals/${rejectTarget.id}/reject`, { note: rejectNote.trim() });
      toast.push(`Proposal #${rejectTarget.id} rejected.`, "ok");
      setRejectTarget(null);
      void qc.invalidateQueries({ queryKey: ["governance"] });
      void qc.invalidateQueries({ queryKey: ["decisions", "proposals"] });
      void qc.invalidateQueries({ queryKey: ["overview"] });
    } catch (e) {
      setRejectErr(e instanceof Error ? e.message : "Failed to reject proposal");
    } finally {
      setRejectBusy(false);
    }
  }

  function renderRow(p: ProposalRecord) {
    return (
      <tr key={p.id}>
        <td>
          <div className="font-medium text-[var(--text-primary)]">{p.summary}</div>
          <details className="text-xs mt-1">
            <summary className="cursor-pointer text-[var(--accent)]">{p.kind}</summary>
            <pre className="whitespace-pre-wrap break-all">{JSON.stringify(p.payload, null, 2)}</pre>
          </details>
          {p.reason && <div className="text-xs text-[var(--text-muted)] mt-0.5">{p.reason}</div>}
        </td>
        <td className="text-xs text-[var(--text-muted)] whitespace-nowrap">
          {p.created_by} {ago(p.created_ms)}
        </td>
        <td className="text-xs">
          <div className="flex flex-wrap items-center gap-1.5">
            <StatePill state={p.status} />
            {p.decided_by && (
              <span className="text-[var(--text-muted)]">
                {p.decided_by} {ago(p.decided_ms)}
                {p.note ? ` · ${p.note}` : ""}
              </span>
            )}
            {p.status === "pending" && !p.can_decide && (
              <span className="text-[var(--text-muted)]">needs {p.needs}</span>
            )}
          </div>
        </td>
        <td className="text-right whitespace-nowrap">
          {p.status === "pending" && p.can_decide && (
            <div className="flex justify-end gap-1.5">
              <Button
                size="sm"
                variant="primary"
                onClick={() => {
                  setApplyTarget(p);
                  setApplyPassword("");
                  setApplyNote("");
                  setApplyErr(null);
                }}
              >
                Apply
              </Button>
              <Button
                size="sm"
                variant="secondary"
                onClick={() => {
                  setRejectTarget(p);
                  setRejectNote("");
                  setRejectErr(null);
                }}
              >
                Reject
              </Button>
            </div>
          )}
        </td>
      </tr>
    );
  }

  return (
    <div className="virca-sections">
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Proposals</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              Changes requested by principals with <code className="font-mono">settings.propose</code>, for what is
              beyond their own permissions (an <code className="font-mono">ai-setup</code> token proposes a role that
              decides or a level above its own). Nothing changes until a person with the required permission confirms
              and applies it.
            </p>
          </div>
        </CardHeader>
        <CardBody className="virca-sections">
          {proposalsQ.isLoading ? (
            <Skeleton className="h-24 w-full" />
          ) : proposalsQ.isError ? (
            <FieldError
              message={proposalsQ.error instanceof Error ? proposalsQ.error.message : "Failed to load proposals."}
            />
          ) : (
            <>
              <div className="virca-stack">
                <h3 className="text-xs font-semibold text-[var(--text-primary)] m-0">Waiting ({pending.length})</h3>
                {pending.length === 0 ? (
                  <EmptyState title="Nothing waiting." />
                ) : (
                  <div className="overflow-x-auto rounded-lg border border-[var(--border-default)]">
                    <table className="virca-table">
                      <thead>
                        <tr>
                          <th>Change</th>
                          <th>Proposed by</th>
                          <th>Status</th>
                          <th className="text-right">Actions</th>
                        </tr>
                      </thead>
                      <tbody>{pending.map(renderRow)}</tbody>
                    </table>
                  </div>
                )}
              </div>

              <div className="virca-stack">
                <h3 className="text-xs font-semibold text-[var(--text-primary)] m-0">Decided ({decided.length})</h3>
                {decided.length === 0 ? (
                  <p className="text-xs text-[var(--text-muted)] m-0">None yet.</p>
                ) : (
                  <div className="overflow-x-auto rounded-lg border border-[var(--border-default)]">
                    <table className="virca-table">
                      <tbody>{decided.map(renderRow)}</tbody>
                    </table>
                  </div>
                )}
              </div>
            </>
          )}
        </CardBody>
      </Card>

      {/* Apply Proposal Dialog */}
      <Dialog
        open={Boolean(applyTarget)}
        onOpenChange={(v) => {
          if (!v && !applyBusy) setApplyTarget(null);
        }}
        title={applyTarget ? `Apply: ${applyTarget.summary}` : "Apply proposal"}
        footer={
          <>
            <Button variant="secondary" onClick={() => setApplyTarget(null)} disabled={applyBusy}>
              Cancel
            </Button>
            <Button variant="primary" onClick={() => void handleApply()} disabled={applyBusy}>
              {applyBusy ? "Applying..." : "Apply"}
            </Button>
          </>
        }
      >
        {applyTarget && (
          <div className="space-y-3">
            {applyTarget.reason && <p className="text-xs text-[var(--text-muted)] m-0">{applyTarget.reason}</p>}
            <pre className="m-0 rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)] p-2.5 font-mono text-xs overflow-x-auto">
              {JSON.stringify(applyTarget.payload, null, 2)}
            </pre>
            {applyTarget.kind === "invite_user" && (
              <div>
                <Label htmlFor="prop-first-pw">
                  First password for {String(applyTarget.payload.username || "user")}
                </Label>
                <Input
                  id="prop-first-pw"
                  type="password"
                  autoComplete="new-password"
                  value={applyPassword}
                  onChange={(e) => setApplyPassword(e.target.value)}
                  required
                />
              </div>
            )}
            <div>
              <Label htmlFor="prop-apply-note">Note (optional)</Label>
              <Input id="prop-apply-note" value={applyNote} onChange={(e) => setApplyNote(e.target.value)} />
            </div>
            <FieldError message={applyErr} />
          </div>
        )}
      </Dialog>

      {/* Reject Proposal Dialog */}
      <Dialog
        open={Boolean(rejectTarget)}
        onOpenChange={(v) => {
          if (!v && !rejectBusy) setRejectTarget(null);
        }}
        title="Reject proposal"
        footer={
          <>
            <Button variant="secondary" onClick={() => setRejectTarget(null)} disabled={rejectBusy}>
              Cancel
            </Button>
            <Button variant="danger" onClick={() => void handleReject()} disabled={rejectBusy || !rejectNote.trim()}>
              {rejectBusy ? "Rejecting..." : "Reject"}
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <div>
            <Label htmlFor="prop-reject-note">Reason (sent to the proposer)</Label>
            <Input
              id="prop-reject-note"
              value={rejectNote}
              onChange={(e) => setRejectNote(e.target.value)}
              required
            />
          </div>
          <FieldError message={rejectErr} />
        </div>
      </Dialog>
    </div>
  );
}
