// SPDX-License-Identifier: AGPL-3.0-only

import { useEffect, useState } from "react";
import { api, appPath } from "../../../src/api/client";
import { Badge } from "../../../src/components/ui/Badge";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../../src/components/ui/Card";
import { ErrorNotice } from "../../../src/components/ui/ErrorNotice";
import { when } from "../../../src/lib/format";
import { RefLink } from "../traces/TracesPage";

export interface LiveRun {
  run_id: string;
  kind: string;
  ref: string;
  owner: string;
  model: string;
  started_ms: number;
  turn: number;
  tool: string | null;
  input_tokens: number;
  output_tokens: number;
  traced: boolean;
  ended_ms?: number;
}

export interface RunsSnapshot {
  now_ms: number;
  running: LiveRun[];
  recent: LiveRun[];
  busy_recent: number;
  busy_last_ms: number | null;
  busy_window_ms: number;
  running_slots: number;
  max_running: number;
}

export function elapsed(ms: number) {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) return `${s} s`;
  const m = Math.floor(s / 60);
  return m < 60 ? `${m} min ${s % 60} s` : `${Math.floor(m / 60)} h ${m % 60} min`;
}

/** The live snapshot: Server-Sent Events through VSERV, the plain answer while they connect. */
function useRuns() {
  const [snap, setSnap] = useState<RunsSnapshot | null>(null);
  const [error, setError] = useState("");
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    let closed = false;
    let src: EventSource | null = null;
    const connect = () => {
      if (closed || typeof EventSource === "undefined") return;
      src = new EventSource(appPath("/api/runs/live"), { withCredentials: true });
      src.addEventListener("runs", (e) => {
        setError("");
        setSnap(JSON.parse((e as MessageEvent).data) as RunsSnapshot);
      });
      // The stream ends after its lifetime: connect again.
      src.addEventListener("end", () => {
        src?.close();
        connect();
      });
      src.onerror = () => {
        src?.close();
        setError("Live updates stopped; reconnecting…");
        if (!closed) setTimeout(connect, 5000);
      };
    };
    api.get<RunsSnapshot>("/api/runs").then((s) => !closed && setSnap((cur) => cur ?? s)).catch((e: Error) => setError(e.message));
    connect();
    const tick = setInterval(() => setNow(Date.now()), 1000);
    return () => {
      closed = true;
      src?.close();
      clearInterval(tick);
    };
  }, []);
  return { snap, error, now };
}

/** Runs in progress on this VPILOT. Cancelling is VSERV's (an Ask is canceled on its page). */
export function RunsPage() {
  const { snap, error, now } = useRuns();
  if (!snap) return error ? <ErrorNotice>{error}</ErrorNotice> : <Skeleton className="h-40 w-full" />;
  const full = snap.running_slots >= snap.max_running;
  return (
    <div className="virca-sections">
      {error && <ErrorNotice>{error}</ErrorNotice>}
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Running now</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              Updates live. To stop an Ask, open it in VIRCA; VIRCA owns the request.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <Badge tone={full ? "warn" : "neutral"}>
              {snap.running_slots} / {snap.max_running} slots (run.max.concurrent)
            </Badge>
            <Badge tone={snap.busy_recent > 0 ? "warn" : "neutral"}>
              {snap.busy_recent} refused as busy in the last {Math.round(snap.busy_window_ms / 60_000)} min
              {snap.busy_last_ms ? ` · last ${when(snap.busy_last_ms)}` : ""}
            </Badge>
          </div>
        </CardHeader>
        <CardBody className="p-0">
          {snap.running.length === 0 ? (
            <div className="p-3"><EmptyState title="Nothing is running" description="Asks, AI schedules, incident AI, Web AI chat and ai_ask calls show here while they run." /></div>
          ) : (
            <div className="overflow-x-auto">
              <table className="virca-table">
                <thead>
                  <tr>
                    {["Run", "Kind", "Reference", "Owner", "Model", "Started", "Elapsed", "Turn", "Tool", "Tokens"].map((h) => <th key={h}>{h}</th>)}
                  </tr>
                </thead>
                <tbody>
                  {snap.running.map((r) => (
                    <tr key={r.run_id}>
                      <td className="font-mono text-xs">{r.run_id}</td>
                      <td>{r.kind}</td>
                      <td><RefLink value={r.ref} /></td>
                      <td>{r.owner}</td>
                      <td>{r.model || "-"}</td>
                      <td className="whitespace-nowrap">{when(r.started_ms)}</td>
                      <td className="whitespace-nowrap">{elapsed(now - r.started_ms)}</td>
                      <td>{r.turn || "-"}</td>
                      <td>{r.tool ? <Badge tone="info">{r.tool}</Badge> : "-"}</td>
                      <td>{(r.input_tokens + r.output_tokens).toLocaleString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardBody>
      </Card>
      <Card>
        <CardHeader><CardTitle>Recently finished</CardTitle></CardHeader>
        <CardBody className="p-0">
          {snap.recent.length === 0 ? (
            <p className="m-0 p-3 text-xs text-[var(--ink-3)]">Nothing finished since VPILOT started.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="virca-table">
                <thead>
                  <tr>{["Run", "Kind", "Reference", "Owner", "Ended", "Took", "Tokens"].map((h) => <th key={h}>{h}</th>)}</tr>
                </thead>
                <tbody>
                  {snap.recent.map((r) => (
                    <tr key={`${r.run_id}-${r.ended_ms}`}>
                      <td className="font-mono text-xs">
                        {r.traced ? <a href={`#traces/${encodeURIComponent(r.run_id)}`} className="text-[var(--accent)] hover:underline">{r.run_id}</a> : r.run_id}
                      </td>
                      <td>{r.kind}</td>
                      <td><RefLink value={r.ref} /></td>
                      <td>{r.owner}</td>
                      <td className="whitespace-nowrap">{when(r.ended_ms)}</td>
                      <td>{elapsed((r.ended_ms ?? r.started_ms) - r.started_ms)}</td>
                      <td>{(r.input_tokens + r.output_tokens).toLocaleString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardBody>
      </Card>
    </div>
  );
}
