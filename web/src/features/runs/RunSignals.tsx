// SPDX-License-Identifier: AGPL-3.0-only

import { Badge, StatePill } from "../../components/ui/Badge";
import { ago, when } from "../../lib/format";
import type { ExecutionRecord } from "./ExecDetailPage";
import type { FlowRunRecord } from "./FlowRunDetailPage";

export interface Alive {
  last_event_ms: number;
  host_connected: boolean;
  host_offline_since_ms: number;
  offline_grace_ms: number;
}
export function isActiveRunStatus(status?: string) {
  return status === "running" || status === "sent";
}
const reasons: Record<string, string> = {
  host_lost: "VGENT no longer had this run when it reconnected (VGENT restarted or reset).",
  host_offline: "The host stayed offline longer than the grace period.",
  timeout: "The run went past its timeout.",
  server_restart: "VSERV restarted during this workflow run.",
};
export function RunSignals({ run, alive, detail = false }: { run: ExecutionRecord; alive?: Alive; detail?: boolean }) {
  return (
    <>
      {alive && isActiveRunStatus(run.status) && (
        <div className="text-xs text-[var(--ink-2)] mt-1">
          last log {alive.last_event_ms ? ago(alive.last_event_ms) : "none yet"}{" "}
          {!!alive.host_offline_since_ms && (
            <span
              title={`The run keeps going on the host; it fails with host_offline if the host stays away ${Math.round(alive.offline_grace_ms / 3600000)}h`}
            >
              <Badge tone="warn">host offline since {ago(alive.host_offline_since_ms)}</Badge>
            </span>
          )}
        </div>
      )}
      {run.err_code ? (
        <div className="text-xs text-[var(--major-ink)]" title={reasons[run.err_code]}>
          <code>{run.err_code}</code> {detail && run.err_msg}
          {detail && <div className="text-[var(--ink-2)]">{reasons[run.err_code]}</div>}
        </div>
      ) : (
        detail && run.err_msg && <div className="text-[var(--ink-2)]">{run.err_msg}</div>
      )}
    </>
  );
}

export function RunsTable({
  rows,
  flows = false,
  alive,
}: {
  rows: (ExecutionRecord | FlowRunRecord)[];
  flows?: boolean;
  alive?: Record<string, Alive>;
}) {
  return (
    <div className="overflow-x-auto">
      <table className="virca-table">
        <thead>
          <tr>
            {flows ? (
              <th>Flow</th>
            ) : (
              <>
                <th>Host book</th>
                <th>Host</th>
              </>
            )}
            <th>Status</th>
            <th>By</th>
            <th>Started</th>
            <th>Took</th>
          </tr>
        </thead>
        <tbody>
          {!rows.length && (
            <tr>
              <td colSpan={flows ? 5 : 6}>No runs yet.</td>
            </tr>
          )}
          {rows.map((r) => {
            const book = "br_exid" in r;
            const id = book ? r.br_exid : r.fw_exid;
            const start = book ? r.started_ms : r.created_ms;
            return (
              <tr key={id}>
                <td>
                  <a
                    className="font-medium text-[var(--accent)] hover:underline"
                    href={`#runs/${book ? "exec" : "flow"}/${encodeURIComponent(id)}`}
                  >
                    {book ? r.book : r.name}
                  </a>{" "}
                  <span className="text-xs text-[var(--ink-2)]">v{r.version}</span>
                </td>
                {book && <td>{r.hostname}</td>}
                <td>
                  <StatePill state={r.status} />
                  {book && <RunSignals run={r} alive={alive?.[id]} />}
                </td>
                <td>{r.requester}</td>
                <td className="whitespace-nowrap">{when(r.created_ms)}</td>
                <td>{start && r.ended_ms ? `${((r.ended_ms - start) / 1000).toFixed(1)}s` : ""}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
