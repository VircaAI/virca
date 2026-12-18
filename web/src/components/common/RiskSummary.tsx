// SPDX-License-Identifier: AGPL-3.0-only

import { ApprovalStepper, controlPlaneStyles } from "@virca/ui/components";
import { isHighRiskSeverity, SeverityGlyph } from "@virca/ui/icons";
import { ShieldCheck } from "lucide-react";
import { useState } from "react";
import { api } from "../../api/client";
import { BUTTON_LABELS } from "../../contracts";
import { cn, when } from "../../lib/format";
import { Badge, type BadgeTone, SeverityPill } from "../ui/Badge";
import { Button } from "../ui/Button";
import { Dialog } from "../ui/Dialog";
import { FieldError, Input, Label } from "../ui/Input";
import { useToast } from "../ui/Toast";

export interface ReviewCall {
  name: string;
  line?: number;
  kind: string;
  severity?: string;
  book?: string;
  import?: string;
  args?: Array<{ name: string; value: string }>;
  in_loop?: boolean;
  in_branch?: boolean;
}

export interface ReviewStep {
  name: string;
  line?: number;
  calls: ReviewCall[];
  rollback: ReviewCall[];
  steps: ReviewStep[];
}

export interface ReviewFunction {
  name: string;
  import?: string;
  severity?: string;
  description?: string;
  type?: string;
  command?: string;
  truncated?: boolean;
  user?: string;
  unknown?: boolean;
  uses?: number;
}

export interface ReviewBookDep {
  name: string;
  version?: number;
  severity?: string;
  title?: string;
  description?: string;
  step_count?: number;
  functions?: ReviewFunction[];
  steps?: ReviewStep[];
  summary?: string;
  risky?: string[];
  imports?: string[];
  top_calls?: ReviewCall[];
  pinned_version?: number | null;
  current_version?: number | null;
  changed?: boolean;
  conditional?: boolean;
  looped?: boolean;
  missing?: boolean;
}

export interface ReviewAnalysis {
  error?: string;
  kind?: "book" | "flow";
  title?: string;
  description?: string;
  summary?: string[];
  risky?: string[];
  steps?: ReviewStep[];
  top_calls?: ReviewCall[];
  step_count?: number;
  functions?: ReviewFunction[];
  books?: ReviewBookDep[];
  imports?: string[];
  source?: string;
  timeout_sec?: number;
}

export interface HostFact {
  vid: string;
  hostname: string;
  group: string;
  days: number;
  new: boolean;
  known_by: string;
}

export interface ScopeFact {
  group: string;
  runs: number;
  ok: number;
  failed: number;
  mark: string;
  mark_by: string;
  label: string;
}

export interface FamiliarityFacts {
  kind: "book" | "flow" | string;
  name: string;
  version: number;
  label: "new_target" | "familiar" | "normal" | string;
  why: string;
  hosts: HostFact[];
  scopes: ScopeFact[];
  familiar: {
    new_host_days: number;
    window_days: number;
    min_success: number;
  };
}

export interface ApprovalStage {
  step: string;
  assignees: string[];
  why?: string;
  approver?: string;
  decided_ms?: number;
}

export interface DeployChangeSet {
  added: string[];
  changed: string[];
  removed: string[];
  unchanged: string[];
}

export interface DeployImpact {
  deployed_version: number;
  kind: "add" | "change" | "remove" | "same" | string;
  change: DeployChangeSet;
  old_content?: string;
  new_content?: string;
  books: Array<{ name: string; version: number; uses: string[] }>;
  flows: string[];
  blocked: boolean;
  removed_in_use: string[];
}

export interface RiskSummaryProps {
  severity?: string | null;
  review?: ReviewAnalysis | null;
  familiarity?: FamiliarityFacts | null;
  canTrust?: boolean;
  stages?: ApprovalStage[];
  currentStage?: number;
  stagesDone?: boolean;
  assignReason?: string;
  assignees?: string[];
  impact?: DeployImpact | null;
  findings?: string[];
  onTrustMarked?: () => void;
  className?: string;
}

interface PendingTrustAction {
  kind: string;
  name: string;
  version: number;
  group: string;
  level: "known" | "familiar";
  description: string;
}

export function severityTone(sev?: string | null): BadgeTone {
  const s = (sev || "normal").toLowerCase();
  if (s === "critical" || s === "major" || s === "high" || s === "destructive") return "danger";
  if (s === "warning" || s === "medium" || s === "change") return "warn";
  if (s === "minor") return "accent";
  if (s === "normal" || s === "low" || s === "info" || s === "read") return "ok";
  return "neutral";
}

export function familiarityTone(label?: string | null): BadgeTone {
  if (label === "familiar") return "ok";
  if (label === "new_target") return "warn";
  return "neutral";
}

export function formatAssignReason(reason?: string | null): string {
  if (!reason) return "";
  const map: Record<string, string> = {
    assigned: "the requester's approvers (any one)",
    "escalated:severity": "their approvers cannot approve this severity, so it went one level up",
    "default:no_approver": "the requester has no approvers, so it went to the default approvers",
    "default:no_available_approver": "no listed approver is available, so it went to the default approvers",
    "fallback:admin": "no default approver is available, so it went to admins",
  };
  if (reason.startsWith("reassigned:approver_disabled")) {
    return "an approver was disabled, so it was reassigned";
  }
  return map[reason] || reason;
}

function stepLabel(step: string): string {
  if (step === "next") return "next approver";
  if (step.startsWith("role:")) return `role: ${step.slice(5)}`;
  return step;
}

export function RiskSummary({
  severity,
  review,
  familiarity,
  canTrust = false,
  stages,
  currentStage = 0,
  stagesDone = false,
  assignReason,
  assignees,
  impact,
  findings,
  onTrustMarked,
  className,
}: RiskSummaryProps) {
  const toast = useToast();
  const [trustModal, setTrustModal] = useState<PendingTrustAction | null>(null);
  const [trustNote, setTrustNote] = useState("");
  const [trustBusy, setTrustBusy] = useState(false);
  const [trustErr, setTrustErr] = useState<string | null>(null);

  const highRisk = Boolean(impact?.blocked) || isHighRiskSeverity(severity);
  const tone = impact?.blocked ? "danger" : severityTone(severity);
  const riskyCalls = review?.risky ?? [];
  const summaryLines = review?.summary ?? [];

  const containerClass = highRisk
    ? controlPlaneStyles.calloutMajor
    : tone === "warn"
      ? controlPlaneStyles.calloutWarn
      : "rounded-[var(--r-lg)] border border-[var(--line-default)] bg-[var(--bg-surface)]";

  const stepperItems = (stages ?? []).map((st, idx) => {
    const approved = Boolean(st.approver);
    const waiting = !approved && !stagesDone && idx === currentStage;
    const who = st.assignees.join(" / ") || "admins";
    return {
      order: idx + 1,
      label: approved
        ? `${stepLabel(st.step)} · ${st.approver} ✓`
        : `${stepLabel(st.step)} (${who})`,
      status: (approved ? "done" : waiting ? "current" : "pending") as "done" | "current" | "pending",
    };
  });

  async function submitTrust() {
    if (!trustModal) return;
    setTrustBusy(true);
    setTrustErr(null);
    try {
      await api.post("/api/trust", {
        kind: trustModal.kind,
        name: trustModal.name,
        version: trustModal.version,
        group: trustModal.group,
        level: trustModal.level,
        note: trustNote.trim(),
      });
      toast.push(`Marked ${trustModal.level}`, "ok");
      setTrustModal(null);
      setTrustNote("");
      onTrustMarked?.();
    } catch (e) {
      setTrustErr(e instanceof Error ? e.message : "Failed to save trust mark");
    } finally {
      setTrustBusy(false);
    }
  }

  return (
    <div className={cn("p-3.5 virca-stack virca-prose", containerClass, className)} data-testid="risk-summary">
      {/* Header row with O4 Severity Glyph */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 flex-wrap">
          {highRisk || tone === "warn" ? (
            <SeverityGlyph
              severity={impact?.blocked ? "critical" : severity}
              size={14}
              style={{ color: highRisk ? "var(--major-ink)" : "var(--warn-ink)" }}
            />
          ) : (
            <ShieldCheck className="h-4 w-4 shrink-0 text-[var(--ok)]" />
          )}
          <span className="text-[length:var(--fs-title)] font-semibold text-[var(--ink-1)]">Risk &amp; Review Rationale</span>
          {severity && <SeverityPill severity={severity} />}
          {familiarity && (
            <Badge tone={familiarityTone(familiarity.label)} data-testid="familiarity-badge">
              {familiarity.label.replace("_", " ")}
            </Badge>
          )}
          {impact && (
            <Badge tone={impact.blocked ? "danger" : impact.kind === "add" || impact.kind === "same" ? "ok" : "warn"}>
              {impact.blocked ? "blocked" : `change: ${impact.kind}`}
            </Badge>
          )}
        </div>
        {assignReason && (
          <span className="text-xs text-[var(--ink-3)]">{formatAssignReason(assignReason)}</span>
        )}
      </div>

      {/* Review summary & risky calls */}
      {review?.error && <p className="text-xs font-medium text-[var(--major-ink)] m-0">{review.error}</p>}
      {summaryLines.length > 0 && (
        <ul className="m-0 pl-4 space-y-1 text-xs text-[var(--ink-2)]">
          {summaryLines.map((line, i) => (
            <li key={i}>{line}</li>
          ))}
        </ul>
      )}
      {riskyCalls.length > 0 && (
        <div className="space-y-1">
          <div className="text-xs font-semibold text-[var(--warn-ink)]">
            Functions at warning or above ({riskyCalls.length})
          </div>
          <div className="flex flex-wrap gap-1.5">
            {riskyCalls.map((item) => {
              const sevMatch = /\((\w+)\)$/.exec(item);
              return (
                <Badge key={item} tone={severityTone(sevMatch?.[1] || "warning")} className="font-mono">
                  {item}
                </Badge>
              );
            })}
          </div>
        </div>
      )}

      {/* Custom findings */}
      {findings && findings.length > 0 && (
        <ul className="m-0 pl-4 space-y-1 text-xs text-[var(--ink-2)]">
          {findings.map((f, i) => (
            <li key={i}>{f}</li>
          ))}
        </ul>
      )}

      {/* Deploy impact summary */}
      {impact && (
        <div className="virca-stack text-xs">
          <div className="flex flex-wrap items-center gap-1.5">
            {impact.change.added.map((fn) => (
              <Badge key={`add-${fn}`} tone="ok" className="font-mono">
                +{fn}
              </Badge>
            ))}
            {impact.change.changed.map((fn) => (
              <Badge key={`chg-${fn}`} tone="warn" className="font-mono">
                ~{fn}
              </Badge>
            ))}
            {impact.change.removed.map((fn) => (
              <Badge key={`rem-${fn}`} tone="danger" className="font-mono">
                -{fn}
              </Badge>
            ))}
            {impact.change.added.length === 0 &&
              impact.change.changed.length === 0 &&
              impact.change.removed.length === 0 && (
                <span className="text-[var(--ink-3)]">No function changes detected.</span>
              )}
          </div>
          {impact.blocked && (
            <p className="m-0 text-xs font-medium text-[var(--major-ink)]">
              Removed functions are still used by ActionBooks: {impact.removed_in_use.join(", ")}. Mark them deprecated
              instead.
            </p>
          )}
          {impact.books.length > 0 && (
            <div className="text-xs text-[var(--ink-2)]">
              Affected ActionBooks:{" "}
              {impact.books.map((b) => `${b.name} v${b.version} (${b.uses.join(", ")})`).join(" · ")}
              {impact.flows.length > 0 ? ` · Flows: ${impact.flows.join(", ")}` : ""}
            </div>
          )}
        </div>
      )}

      {/* Inline Approval Stepper (Prototype A) */}
      {stages && stages.length > 0 ? (
        <div className="space-y-1.5 border-t border-[var(--line-subtle)] pt-2.5" data-testid="approval-chain">
          <div className="text-xs font-semibold text-[var(--ink-3)]">
            Approval chain ({stages.length} {stages.length === 1 ? "step" : "steps"})
          </div>
          <ApprovalStepper steps={stepperItems} />
          {stages.some((st) => st.decided_ms) && (
            <div className="flex flex-wrap gap-3 text-xs text-[var(--ink-3)]">
              {stages
                .filter((st) => st.approver && st.decided_ms)
                .map((st, idx) => (
                  <span key={idx}>
                    Step {idx + 1}: {st.approver} ({when(st.decided_ms!)})
                  </span>
                ))}
            </div>
          )}
        </div>
      ) : assignees && assignees.length > 0 ? (
        <div className="text-xs text-[var(--ink-2)] border-t border-[var(--line-subtle)] pt-2">
          <span className="font-medium text-[var(--ink-1)]">Approvers:</span> {assignees.join(", ")}
        </div>
      ) : null}

      {/* Familiarity details & trust controls */}
      {familiarity && (
        <div className="space-y-2 border-t border-[var(--line-subtle)] pt-2.5" data-testid="familiarity-section">
          <p className="text-xs text-[var(--ink-2)]">
            <span className="font-medium text-[var(--ink-1)]">Familiarity:</span> {familiarity.why}.{" "}
            <span className="text-[var(--ink-3)]">
              (Familiar = {familiarity.familiar.min_success}+ successful runs of v{familiarity.version} in{" "}
              {familiarity.familiar.window_days}d with 0 failures, or marked by a person.)
            </span>
          </p>

          {familiarity.hosts.length > 0 && (
            <div className="space-y-1">
              {familiarity.hosts.map((h) => (
                <div key={h.vid} className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span>
                    <strong className="text-[var(--ink-1)]">{h.hostname}</strong>{" "}
                    <span className="text-[var(--ink-3)]">
                      ({h.group || "no group"} · registered{" "}
                      {h.days === 0 ? "today" : h.days === 1 ? "1 day ago" : `${h.days} days ago`})
                    </span>
                  </span>
                  <div className="flex items-center gap-1.5">
                    {h.new ? (
                      <>
                        <Badge tone="warn">new host</Badge>
                        {canTrust && (
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => {
                              setTrustErr(null);
                              setTrustNote("");
                              setTrustModal({
                                kind: "host",
                                name: h.vid,
                                version: 0,
                                group: "",
                                level: "known",
                                description: `Host ${h.hostname} is known: it no longer counts as new.`,
                              });
                            }}
                          >
                            Mark host known
                          </Button>
                        )}
                      </>
                    ) : h.known_by ? (
                      <span className="text-xs text-[var(--ink-3)]">marked known by {h.known_by}</span>
                    ) : (
                      <span className="text-xs text-[var(--ink-3)]">
                        older than {familiarity.familiar.new_host_days}d
                      </span>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}

          {familiarity.scopes.length > 0 && (
            <div className="space-y-1.5">
              {familiarity.scopes.map((sc) => {
                const where = familiarity.kind === "flow" ? "this ActionFlow" : `group ${sc.group || "(none)"}`;
                return (
                  <div
                    key={sc.group || "flow"}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-[var(--r-md)] bg-[var(--bg-surface)] border border-[var(--line-default)] px-2.5 py-1.5 text-xs"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium text-[var(--ink-1)]">{where}</span>
                      <span className="text-[var(--ink-3)]">
                        {sc.runs > 0
                          ? `${sc.ok} ok, ${sc.failed} failed in ${familiarity.familiar.window_days}d (${sc.runs} total)`
                          : "never ran"}
                      </span>
                      <Badge tone={familiarityTone(sc.label)}>{sc.label.replace("_", " ")}</Badge>
                      {sc.mark && (
                        <span className="text-xs text-[var(--ink-3)]">
                          marked {sc.mark} by {sc.mark_by}
                        </span>
                      )}
                    </div>
                    {canTrust && (
                      <div className="flex items-center gap-1.5">
                        {sc.mark !== "familiar" && (
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => {
                              setTrustErr(null);
                              setTrustNote("");
                              setTrustModal({
                                kind: familiarity.kind,
                                name: familiarity.name,
                                version: familiarity.version,
                                group: sc.group,
                                level: "familiar",
                                description: `${familiarity.name} v${familiarity.version} in ${where} is familiar: approval lines treat it as familiar from now on.`,
                              });
                            }}
                          >
                            {BUTTON_LABELS.MARK_FAMILIAR}
                          </Button>
                        )}
                        {!sc.mark && sc.runs === 0 && (
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => {
                              setTrustErr(null);
                              setTrustNote("");
                              setTrustModal({
                                kind: familiarity.kind,
                                name: familiarity.name,
                                version: familiarity.version,
                                group: sc.group,
                                level: "known",
                                description: `${familiarity.name} v${familiarity.version} in ${where} is known: no longer a new target.`,
                              });
                            }}
                          >
                            Mark known
                          </Button>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* Trust mark dialog */}
      <Dialog
        open={Boolean(trustModal)}
        onOpenChange={(open) => {
          if (!open) setTrustModal(null);
        }}
        title={trustModal?.level === "familiar" ? BUTTON_LABELS.MARK_FAMILIAR : "Mark known"}
        description="Applies to future requests. This request keeps its existing approval line."
        footer={
          <>
            <Button variant="secondary" onClick={() => setTrustModal(null)} disabled={trustBusy}>
              Cancel
            </Button>
            <Button variant="primary" onClick={() => void submitTrust()} disabled={trustBusy}>
              {trustBusy ? "Saving..." : trustModal?.level === "familiar" ? BUTTON_LABELS.MARK_FAMILIAR : "Mark known"}
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          {trustModal && <p className="text-xs text-[var(--ink-2)] m-0">{trustModal.description}</p>}
          <div>
            <Label htmlFor="trust-note">Why (optional)</Label>
            <Input
              id="trust-note"
              value={trustNote}
              onChange={(e) => setTrustNote(e.target.value)}
              placeholder="e.g. Verified in staging and safe to run"
            />
          </div>
          <FieldError message={trustErr} />
        </div>
      </Dialog>
    </div>
  );
}
