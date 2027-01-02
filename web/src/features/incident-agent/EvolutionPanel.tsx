// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "../../api/client";
import { Badge, type BadgeTone } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { ErrorNotice } from "../../components/ui/ErrorNotice";
import { when } from "../../lib/format";

export interface EvalRun {
  tier: string;
  total: number;
  failed: number;
  passed: boolean;
  by: string;
  created_ms: number;
  /** An eval VSERV ran that could not finish (no bundle, no model route, budget). */
  error?: string;
}

export interface HarnessVersion {
  scope: string;
  version: number;
  content: string;
  base_content?: string;
  base_version: number;
  by: string;
  ms: number;
  note: string;
  status: "active" | "proposed" | "shadow" | "rejected" | "rolled_back";
  cases: number[];
  decided_by: string;
  decided_ms: number;
  evals: EvalRun[];
  eval_running?: boolean;
  /** A guide in shadow: how its candidate runs compare with the plans that ran. */
  candidates?: { runs: number; judged: number; better: number; worse: number; harmful: number };
}

export interface Evolution {
  bundles: { id: string; label: string; evolves: boolean; scopes: string[] }[];
  proposals: HarnessVersion[];
  timeline: HarnessVersion[];
  can_approve: boolean;
  can_manage: boolean;
  max_diff_bytes: number;
  /** The agent's reflection over recent cases, which writes proposals. */
  reflection?: { runs: number; last_ms: number; last_note: string; last_status: string; cases_since: number; every_cases: number; min_gap_hours: number } | null;
}

const STATUS_TONE: Record<HarnessVersion["status"], BadgeTone> = {
  active: "ok",
  proposed: "info",
  shadow: "accent",
  rejected: "neutral",
  rolled_back: "warn",
};

/** Lines the proposal adds (+) and removes (−) compared with the text it changes. */
export function lineDiff(base: string, next: string): { sign: "+" | "-" | " "; text: string }[] {
  const a = base.split("\n");
  const b = next.split("\n");
  const inA = new Set(a);
  const inB = new Set(b);
  return [...a.filter((l) => !inB.has(l)).map((text) => ({ sign: "-" as const, text })), ...b.map((text) => ({ sign: inA.has(text) ? (" " as const) : ("+" as const), text }))];
}

function Proposal({ p, data }: { p: HarnessVersion; data: Evolution }) {
  const qc = useQueryClient();
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const act = async (action: "shadow" | "promote" | "reject" | "eval") => {
    setBusy(true);
    setError(null);
    try {
      await api.post(`/api/ai/harness/proposals/${encodeURIComponent(p.scope)}/${p.version}/${action}`, action === "eval" ? {} : { note: "" });
      await qc.invalidateQueries({ queryKey: ["harness-evolution"] });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };
  const passed = p.evals.some((e) => e.passed);
  return (
    <div className="space-y-1 rounded-lg border border-[var(--border-default)] p-2 text-xs">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono">
          {p.scope} v{p.version}
        </span>
        <Badge tone={STATUS_TONE[p.status]}>{p.status}</Badge>
        <span className="text-[var(--text-muted)]">
          changes v{p.base_version} · by {p.by} · {when(p.ms)}
        </span>
        {p.cases.length > 0 && (
          <span>
            cites{" "}
            {p.cases.map((c) => (
              <a key={c} className="mr-1 text-[var(--accent)]" href={`#incidents/${c}`}>
                #{c}
              </a>
            ))}
          </span>
        )}
      </div>
      {p.note && <p className="m-0">{p.note}</p>}
      <pre className="m-0 max-h-48 overflow-auto rounded bg-[var(--bg-subtle)] p-2 font-mono text-[11px]" aria-label={`diff ${p.scope} v${p.version}`}>
        {lineDiff(p.base_content ?? "", p.content).map((l, i) => (
          <div key={i} className={l.sign === "+" ? "text-[var(--ok)]" : l.sign === "-" ? "text-[var(--major-ink)]" : ""}>
            {l.sign} {l.text}
          </div>
        ))}
      </pre>
      <div className="text-[var(--text-muted)]">
        Eval:{" "}
        {p.evals.length === 0
          ? "none yet"
          : p.evals.map((e) => (e.error ? `could not run: ${e.error}` : `${e.tier} ${e.total - e.failed}/${e.total}${e.passed ? " passed" : ""}`)).join(" · ")}
        {p.eval_running && " · a live eval is running"}
      </div>
      {p.candidates && (
        <div className="text-[var(--text-muted)]">
          Candidate runs: {p.candidates.runs} ({p.candidates.judged} judged: {p.candidates.better} better, {p.candidates.worse} worse,{" "}
          {p.candidates.harmful} harmful)
        </div>
      )}
      <div className="flex flex-wrap gap-1">
        {data.can_manage && (
          <Button size="sm" variant="secondary" disabled={busy || !!p.eval_running} onClick={() => void act("eval")}>
            Run live eval
          </Button>
        )}
        {data.can_manage && p.status === "proposed" && (
          <Button size="sm" variant="secondary" disabled={busy} onClick={() => void act("shadow")}>
            Try in shadow
          </Button>
        )}
        {data.can_approve && (
          <Button size="sm" disabled={busy || !passed} title={passed ? undefined : "needs a passing live replay eval"} onClick={() => void act("promote")}>
            Promote
          </Button>
        )}
        {data.can_approve && (
          <Button size="sm" variant="secondary" disabled={busy} onClick={() => void act("reject")}>
            Reject
          </Button>
        )}
      </div>
      {error && <ErrorNotice>{error}</ErrorNotice>}
    </div>
  );
}

/** The learning review queue (proposed harness changes) and the evolution timeline. */
export function EvolutionPanel() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["harness-evolution"], queryFn: () => api.get<Evolution>("/api/ai/harness/evolution") });
  const [error, setError] = useState<string | null>(null);
  if (q.error) return <ErrorNotice onRetry={() => void q.refetch()}>{q.error.message}</ErrorNotice>;
  const d = q.data;
  if (!d) return null;
  const rollback = async (v: HarnessVersion) => {
    setError(null);
    try {
      await api.post(`/api/ai/harness/proposals/${encodeURIComponent(v.scope)}/${v.version}/rollback`, { note: "" });
      await qc.invalidateQueries({ queryKey: ["harness-evolution"] });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };
  const evolving = d.bundles.filter((b) => b.evolves).map((b) => b.label);
  const fixed = d.bundles.filter((b) => !b.evolves).map((b) => b.label);
  return (
    <div className="space-y-3">
      <p className="m-0 text-[11px] text-[var(--text-muted)]">
        Evolves: {evolving.join(", ") || "none"}. Never evolves: {fixed.join(", ") || "none"}. A proposal changes at most {d.max_diff_bytes} bytes,
        runs only after a passing live replay eval and a person with ai.harness.approve promotes it, and can be rolled back.
      </p>
      {d.reflection && (
        <p className="m-0 text-xs" aria-label="reflection">
          Reflection:{" "}
          {d.reflection.runs === 0 ? "not run yet" : `last ${when(d.reflection.last_ms)} (${d.reflection.last_status}${d.reflection.last_note ? `: ${d.reflection.last_note}` : ""})`}
          <span className="text-[var(--text-muted)]">
            {" "}
            · {d.reflection.cases_since} new case(s); the next one starts after {d.reflection.every_cases}, at most once per {d.reflection.min_gap_hours} h
          </span>
        </p>
      )}
      <div className="space-y-2">
        <div className="text-xs font-semibold text-[var(--text-muted)]">Review queue ({d.proposals.length})</div>
        {d.proposals.length === 0 ? (
          <p className="m-0 text-xs text-[var(--text-muted)]">No proposals waiting.</p>
        ) : (
          d.proposals.map((p) => <Proposal key={`${p.scope}:${p.version}`} p={p} data={d} />)
        )}
      </div>
      <div className="space-y-1">
        <div className="text-xs font-semibold text-[var(--text-muted)]">Timeline</div>
        {d.timeline.length === 0 ? (
          <p className="m-0 text-xs text-[var(--text-muted)]">No versions yet.</p>
        ) : (
          <ol className="m-0 list-none space-y-1 p-0 text-xs">
            {d.timeline.slice(0, 30).map((v) => (
              <li key={`${v.scope}:${v.version}`} className="flex flex-wrap items-center gap-2">
                <span className="text-[var(--text-muted)]">{when(v.decided_ms || v.ms)}</span>
                <span className="font-mono">
                  {v.scope} v{v.version}
                </span>
                <Badge tone={STATUS_TONE[v.status]}>{v.status}</Badge>
                <span className="text-[var(--text-muted)]">
                  {v.decided_by ? `by ${v.decided_by}` : `by ${v.by}`}
                  {v.note ? ` · ${v.note}` : ""}
                </span>
                {d.can_approve && v.status === "active" && v.base_version > 0 && (
                  <Button size="sm" variant="secondary" onClick={() => void rollback(v)}>
                    Roll back
                  </Button>
                )}
              </li>
            ))}
          </ol>
        )}
      </div>
      {error && <ErrorNotice>{error}</ErrorNotice>}
    </div>
  );
}
