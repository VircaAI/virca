// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { DetailPaneFrame, KvGrid, StickyActionBar } from "@virca/ui/components";
import { Layers } from "lucide-react";
import { useState } from "react";
import { api } from "../../api/client";
import type { MeResponse } from "../../api/types";
import { DiffView } from "../../components/common/DiffView";
import { type DeployImpact, RiskSummary } from "../../components/common/RiskSummary";
import { Badge, SeverityPill, StatePill } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../components/ui/Card";
import { FieldError } from "../../components/ui/Input";
import { useToast } from "../../components/ui/Toast";
import { DeployActions } from "./DeployActions";
import { when } from "../../lib/format";
import { navigate } from "../../router/hashRouter";

export interface DeployRequestSummary {
  id: string;
  name: string;
  os: string;
  version: number;
  base_version: number;
  action_group: string;
  function_request: string;
  purpose: string;
  severity: string;
  requester: string;
  status: string;
  assignees: string[];
  assign_reason: string;
  decided_by: string;
  decided_ms: number;
  note: string;
  created_ms: number;
  bundle: string;
  /**
   * The version of the bundle's pending set, which a bundle decision sends back. Only on bundled
   * requests whose bundle can be decided as one; the others are decided one at a time.
   */
  bundle_version?: string;
  can_decide: boolean;
  mine: boolean;
}

export interface DeployHistoryEntry {
  action_group: string;
  version: number;
  prev_version: number;
  by: string;
  ms: number;
  request_id: string;
}

export interface DeployRequestDetail extends DeployRequestSummary {
  impact: DeployImpact;
  function_request_detail?: {
    id: string;
    title: string;
    status: string;
    needs: Array<{ requester: string; purpose: string; action_group: string; created_ms: number }>;
  };
  history: DeployHistoryEntry[];
}

export interface DeployDetailPaneProps {
  id: string;
  me: MeResponse;
  bundlePeers?: DeployRequestSummary[];
  onMutated?: () => void;
  onResult?: (message: string) => void;
}

export function DeployDetailPane({ id, me: _me, bundlePeers = [], onMutated, onResult }: DeployDetailPaneProps) {
  const qc = useQueryClient();
  const toast = useToast();

  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const query = useQuery({
    queryKey: ["deploy-request", id],
    queryFn: () => api.get<DeployRequestDetail>(`/api/deploy-requests/${encodeURIComponent(id)}`),
  });

  if (query.isLoading) {
    return (
      <DetailPaneFrame>
        <Skeleton className="h-24 w-full rounded-[var(--r-lg)]" />
        <Skeleton className="h-56 w-full rounded-[var(--r-lg)]" />
      </DetailPaneFrame>
    );
  }

  if (query.isError || !query.data) {
    return (
      <DetailPaneFrame>
        <EmptyState
          title="Could not load deploy request"
          description={query.error instanceof Error ? query.error.message : "Unknown error"}
          action={<Button onClick={() => void query.refetch()}>Retry</Button>}
        />
      </DetailPaneFrame>
    );
  }

  const d = query.data;
  const peers = d.bundle ? bundlePeers.filter((p) => p.bundle === d.bundle) : [];
  function report(message: string) {
    if (onResult) onResult(message);
    else setActionError(message);
  }

  async function refresh() {
    await qc.invalidateQueries({ queryKey: ["deploy-request", id] });
    await qc.invalidateQueries({ queryKey: ["decisions", "deploy-requests"] });
    onMutated?.();
  }

  async function handleCancel() {
    setBusy(true);
    setActionError(null);
    try {
      await api.post(`/api/deploy-requests/${encodeURIComponent(id)}/cancel`);
      toast.push("Deploy request canceled", "info");
      await refresh();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : "Cancel failed");
    } finally {
      setBusy(false);
    }
  }

  const stickyBar =
    d.status === "pending" && (d.can_decide || d.mine) ? (
      <div>
        {actionError && (
          <div className="px-6 py-1.5 bg-[var(--major-surface)] border-t border-[var(--major-line)]">
            <FieldError message={actionError} />
          </div>
        )}
        <StickyActionBar
          actions={
            <>
              {d.mine && (
                <Button variant="secondary" onClick={() => void handleCancel()} disabled={busy}>
                  Cancel
                </Button>
              )}
              {d.can_decide && (
                <DeployActions
                  items={[d]}
                  blocked={busy || d.impact?.blocked}
                  onResult={report}
                  onMutated={onMutated}
                />
              )}
            </>
          }
        />
      </div>
    ) : undefined;

  return (
    <DetailPaneFrame testId="deploy-detail-pane" stickyBar={stickyBar}>
      {/* Top Header Strip */}
      <div className="space-y-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <SeverityPill severity={d.severity} />
          <Badge tone="neutral">Deploy Request</Badge>
          <Badge tone="neutral">{d.os}</Badge>
          <StatePill state={d.status} />
          {d.bundle && (
            <Badge tone="accent">
              <Layers className="h-3 w-3" />
              bundle {d.bundle}
            </Badge>
          )}
        </div>
        <div>
          <h2 className="text-[length:var(--fs-page)] font-bold tracking-[-0.015em] text-[var(--ink-1)] m-0">
            <code>{d.os}/{d.name}</code> v{d.version} → {d.action_group}
          </h2>
          <p className="mt-1 text-xs text-[var(--ink-3)] m-0">
            Requested by <strong className="text-[var(--ink-2)]">{d.requester}</strong> · {when(d.created_ms)}
          </p>
        </div>
      </div>

      {/* 4-column KV Summary Strip */}
      <KvGrid
        items={[
          { label: "Action Group", value: d.action_group },
          {
            label: "Group Runs Now",
            value: d.impact?.deployed_version ? `v${d.impact.deployed_version} → v${d.version}` : `new → v${d.version}`,
          },
          {
            label: "Change Kind",
            value: d.impact?.blocked ? "Blocked" : d.impact?.kind || "change",
            tone: d.impact?.blocked ? "major" : d.impact?.kind === "add" ? "ok" : "warn",
          },
          {
            label: "Affected Books",
            value: `${d.impact?.books?.length ?? 0} book(s) · ${d.impact?.flows?.length ?? 0} flow(s)`,
          },
        ]}
      />

      {peers.length > 1 && (
        <div
          className="rounded-[var(--r-lg)] border border-[var(--accent-border)] bg-[var(--accent-soft)] p-3.5 space-y-2 text-xs"
          data-testid="deploy-bundle-bar"
        >
          <strong>{d.purpose || "Requested together"}</strong> · {peers.length} files → {d.action_group} · {d.requester}
          <p>Review each Diff before deciding. A supervisor manually approves base and library add-on deployments.</p>
          <div className="flex flex-wrap gap-3">
            {peers.map((p) => (
              <a
                key={p.id}
                className="text-[var(--accent-ink)] hover:underline"
                href={`#requests/deploy/${encodeURIComponent(p.id)}`}
              >
                Diff · {p.name}
              </a>
            ))}
          </div>
          <DeployActions items={peers} onResult={report} onMutated={onMutated} />
        </div>
      )}

      {/* Pinned inline O4 risk rationale */}
      <RiskSummary severity={d.severity} impact={d.impact} assignReason={d.assign_reason} assignees={d.assignees} />

      {/* Purpose & Decision Record */}
      {(d.purpose || d.decided_by) && (
        <Card>
          <CardHeader>
            <CardTitle>Purpose &amp; Context</CardTitle>
          </CardHeader>
          <CardBody className="virca-stack">
            {d.purpose && <p className="m-0 whitespace-pre-wrap text-[var(--ink-1)]">{d.purpose}</p>}
            {d.decided_by && (
              <div className="rounded-[var(--r-md)] border border-[var(--line-default)] bg-[var(--bg-surface-2)] px-3 py-2 flex flex-wrap items-center gap-2">
                <span className="text-[var(--ink-3)]">Decided by</span>
                <strong className="text-[var(--ink-1)]">{d.decided_by}</strong>
                <span className="text-[var(--ink-3)]">· {when(d.decided_ms)}</span>
                {d.note && <span className="text-[var(--ink-2)]">· {d.note}</span>}
              </div>
            )}
          </CardBody>
        </Card>
      )}

      {/* Line-by-line Diff */}
      <DiffView
        oldText={d.impact?.old_content || ""}
        newText={d.impact?.new_content || ""}
        title={`${d.os}/${d.name} (${d.base_version ? `v${d.base_version}` : "new"} → v${d.version})`}
        emptyMessage="No file content differences."
      />

      {/* Linked Function Request */}
      {d.function_request_detail && (
        <Card>
          <CardHeader>
            <CardTitle>Linked Function Request</CardTitle>
            <Button
              size="sm"
              variant="ghost"
              onClick={() => navigate(`#requests/function/${encodeURIComponent(d.function_request)}`)}
            >
              Open request
            </Button>
          </CardHeader>
          <CardBody className="space-y-1">
            <div className="font-medium text-[var(--ink-1)]">{d.function_request_detail.title}</div>
            <div className="text-[var(--ink-3)]">
              {d.function_request_detail.needs.length} need(s) · status: {d.function_request_detail.status}
            </div>
          </CardBody>
        </Card>
      )}

      {/* Deploy History */}
      {d.history && d.history.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>Deploy History</CardTitle>
          </CardHeader>
          <CardBody className="p-0">
            <div className="overflow-x-auto">
              <table className="virca-table">
                <thead>
                  <tr>
                    <th>Group</th>
                    <th>Transition</th>
                    <th>By</th>
                    <th>When</th>
                  </tr>
                </thead>
                <tbody>
                  {d.history.map((h, i) => (
                    <tr key={`${h.ms}-${i}`}>
                      <td className="font-medium">{h.action_group}</td>
                      <td className="font-mono">
                        v{h.prev_version} → v{h.version}
                      </td>
                      <td className="text-[var(--ink-2)]">{h.by}</td>
                      <td className="text-xs text-[var(--ink-3)]">{when(h.ms)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </CardBody>
        </Card>
      )}
    </DetailPaneFrame>
  );
}
