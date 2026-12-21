// SPDX-License-Identifier: AGPL-3.0-only

import { StatePill } from "../../components/ui/Badge";
import type { LogLine } from "../action-logs/LogKind";
import type { ExecutionRecord } from "./ExecDetailPage";
import type { FlowRunRecord } from "./FlowRunDetailPage";
import { isActiveRunStatus } from "./RunSignals";

function duration(ms: number) {
  return ms >= 60000 ? `${(ms / 60000).toFixed(1)} min` : `${(ms / 1000).toFixed(1)} s`;
}
export function CallDiagram({ run, books, log }: { run: FlowRunRecord; books: ExecutionRecord[]; log: LogLine[] }) {
  if (!books.length) return <p>This run called no host books.</p>;
  const groups = new Map<string, ExecutionRecord[]>();
  const steps = new Map<string, string>();
  for (const line of log) {
    const step = line.step || "";
    if (line.kind === "step" && line.text === "start") groups.set(step, []);
    if (line.kind === "book_start") {
      const match = /\(br_exid (\d+)\)/.exec(line.text ?? "");
      if (match) steps.set(match[1], step);
    }
  }
  const now = Date.now();
  const start = run.created_ms;
  let end = Math.max(start + 1000, run.ended_ms || 0);
  for (const b of [...books].sort((a, b) => a.created_ms - b.created_ms)) {
    const step = steps.get(b.br_exid) ?? "";
    if (!groups.has(step)) groups.set(step, []);
    groups.get(step)!.push(b);
    end = Math.max(end, b.ended_ms || (isActiveRunStatus(b.status) ? now : b.created_ms));
  }
  const pos = (ms: number) => Math.min(100, Math.max(0, ((ms - start) * 100) / (end - start)));
  return (
    <div className="call-diagram text-xs">
      <div className="call-row">
        <div className="truncate">
          <b>{run.name}</b> <StatePill state={run.status} />
        </div>
        <div className="flex justify-between text-[var(--ink-2)]">
          <span>{new Date(start).toLocaleTimeString()}</span>
          <span>
            {duration(end - start)}
            {run.status === "running" && " so far"}
          </span>
        </div>
      </div>
      {Array.from(groups, ([step, rows]) =>
        rows.length ? (
          <div key={step}>
            <h4 className="font-semibold my-2">{step ? `STEP ${step}` : "Outside a step"}</h4>
            {rows.map((b) => {
              const open = isActiveRunStatus(b.status);
              const a = b.started_ms || b.created_ms;
              const z = b.ended_ms || (open ? now : a);
              const tip = `${b.book} on ${b.hostname} · ${b.status}${b.err_code ? " (" + b.err_code + ")" : ""} · ${duration(Math.max(0, z - a))}`;
              const href = `#runs/exec/${encodeURIComponent(b.br_exid)}`;
              const tone = b.status === "completed" ? "ok" : open ? "active" : b.status === "canceled" ? "warn" : "bad";
              return (
                <div className="call-row" key={b.br_exid}>
                  <div className="truncate" title={tip}>
                    <a className="text-[var(--accent)] hover:underline" href={href}>
                      {b.book}
                    </a>{" "}
                    @ {b.hostname}
                    {b.handoff_from && " · handoff"}
                  </div>
                  <div className="call-track">
                    <a
                      className="call-bar"
                      data-tone={tone}
                      style={{ left: `${pos(a)}%`, width: `${Math.max(0.6, pos(z) - pos(a))}%` }}
                      href={href}
                      title={tip}
                      aria-label={tip}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        ) : null,
      )}
    </div>
  );
}
