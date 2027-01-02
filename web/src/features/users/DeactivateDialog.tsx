// SPDX-License-Identifier: AGPL-3.0-only

import { useEffect, useState } from "react";
import { api } from "../../api/client";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Dialog } from "../../components/ui/Dialog";
import { FieldError, Label, Select } from "../../components/ui/Input";

/** One thing that still depends on the account (from the server's disable/revoke check). */
export interface Blocker {
  kind: string;
  target: string;
  what: string;
  href: string;
}

interface TransferResult {
  done: Record<string, unknown>[];
  blockers: Blocker[];
}

/**
 * Nothing is disabled silently: the dialog lists what still depends on a user or token, offers to
 * move it in one go, and allows the deactivation only when the list is empty.
 */
export function DeactivateDialog({
  open,
  kind,
  name,
  checkUrl,
  transferUrl,
  approverChoices,
  ownerChoices,
  actionLabel,
  onConfirm,
  onClose,
}: {
  open: boolean;
  kind: "user" | "token";
  name: string;
  checkUrl: string;
  transferUrl: string;
  /** Users and tokens that can be someone's upper approver. */
  approverChoices: string[];
  /** New owners (user) or Run-as tokens (token) for the schedules and rules. */
  ownerChoices: string[];
  actionLabel: string;
  onConfirm: () => Promise<void>;
  onClose: () => void;
}) {
  const [blockers, setBlockers] = useState<Blocker[] | null>(null);
  const [willCancel, setWillCancel] = useState<Blocker[]>([]);
  const [upper, setUpper] = useState("");
  const [owner, setOwner] = useState("");
  const [stop, setStop] = useState<string[]>([]);
  const [passOn, setPassOn] = useState(true);
  const [endDelegations, setEndDelegations] = useState(true);
  const [aiOff, setAiOff] = useState(true);
  const [done, setDone] = useState<Record<string, unknown>[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setBlockers(null);
    setWillCancel([]);
    setDone([]);
    setError(null);
    setStop([]);
    api
      .get<{ blockers: Blocker[]; will_cancel?: Blocker[] }>(checkUrl)
      .then((v) => {
        setBlockers(v.blockers);
        setWillCancel(v.will_cancel ?? []);
      })
      .catch((e: unknown) => setError(e instanceof Error ? e.message : "Could not check what depends on it"));
  }, [open, checkUrl]);

  const has = (k: string) => (blockers ?? []).some((b) => b.kind === k);
  const movable = (blockers ?? []).filter((b) =>
    ["upline", "schedule", "rule", "pending", "delegation", "ai_approver"].includes(b.kind),
  );
  const schedules = (blockers ?? []).filter((b) => b.kind === "schedule");

  async function move() {
    setBusy(true);
    setError(null);
    try {
      const body =
        kind === "user"
          ? { upper_approver: upper, run_as: owner, stop_schedules: stop, pass_on_pending: passOn, end_delegations: endDelegations }
          : { upper_approver: upper, run_as: owner, stop_schedules: stop, pass_on_pending: passOn, ai_approver_off: aiOff };
      const v = await api.post<TransferResult>(transferUrl, body);
      setDone(v.done);
      setBlockers(v.blockers);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not move them");
    } finally {
      setBusy(false);
    }
  }

  async function confirm() {
    setBusy(true);
    setError(null);
    try {
      await onConfirm();
    } catch (e) {
      setError(e instanceof Error ? e.message : `Could not ${actionLabel.toLowerCase()}`);
    } finally {
      setBusy(false);
    }
  }

  const describe = (d: Record<string, unknown>): string => {
    if (d.schedule) {
      if (d.state === "stopped") return `schedule ${String(d.schedule)} stopped`;
      const note = d.within === false ? " · above its level: runs will be refused" : "";
      return `schedule ${String(d.schedule)} → runs as ${String(d.run_as)}${note}`;
    }
    if (d.moved) return `${String(d.moved)} → upper approver ${String(d.to)}`;
    if (d.passed_on) return `pending ${String(d.passed_on)} passed on`;
    if (d.execution_rules_run_as) return `the execution rules now act as ${String(d.execution_rules_run_as)}`;
    if (d.ai_approver) return "AI approver switched off";
    if (d.delegations_ended) return `${String(d.delegations_ended)} delegation(s) ended`;
    return JSON.stringify(d);
  };

  const empty = blockers !== null && blockers.length === 0;
  return (
    <Dialog
      open={open}
      onOpenChange={(v) => {
        if (!v && !busy) onClose();
      }}
      title={`${actionLabel} ${name}`}
      maxWidth="max-w-xl"
      footer={
        <>
          <Button variant="secondary" onClick={onClose} disabled={busy}>
            Cancel
          </Button>
          <Button variant="danger" onClick={() => void confirm()} disabled={busy || !empty} data-testid="deactivate-confirm">
            {actionLabel}
          </Button>
        </>
      }
    >
      <div className="space-y-3 text-xs" data-testid="deactivate-dialog">
        {blockers === null && !error && <p className="m-0">Checking what depends on {name}…</p>}
        {empty && (
          <p className="m-0" data-testid="deactivate-clear">
            Nothing depends on {name} any more. {kind === "user" ? "Disabling stops sign-in; the account stays and can be enabled again." : "Revoking stops the token for good; it can then be deleted."}
          </p>
        )}
        {blockers && blockers.length > 0 && (
          <>
            <p className="m-0">
              Nothing is turned off silently. Move what depends on <strong>{name}</strong> first; {actionLabel.toLowerCase()}{" "}
              is possible once this list is empty.
            </p>
            <ul className="m-0 space-y-1 pl-4" data-testid="deactivate-blockers">
              {blockers.map((b) => (
                <li key={`${b.kind}:${b.target}`}>
                  <a href={b.href}>{b.what}</a>
                  {!["upline", "schedule", "rule", "pending", "delegation", "ai_approver"].includes(b.kind) && (
                    <span className="text-[var(--text-muted)]"> (resolve it there)</span>
                  )}
                </li>
              ))}
            </ul>
          </>
        )}
        {willCancel.length > 0 && (
          <div
            className="space-y-1 rounded-lg border border-[var(--warn)]/40 bg-[var(--warn-soft)] p-2.5"
            data-testid="deactivate-will-cancel"
          >
            <div className="font-medium">
              {willCancel.length} pending request{willCancel.length === 1 ? "" : "s"} made by {name} will be canceled
              (reason: {kind === "user" ? "requester disabled" : "requesting token revoked"}); the approvers who had
              them are told.
            </div>
            <ul className="m-0 space-y-0.5 pl-4">
              {willCancel.map((b) => (
                <li key={`${b.kind}:${b.target}`}>
                  <a href={b.href}>{b.what}</a>
                </li>
              ))}
            </ul>
          </div>
        )}
        {movable.length > 0 && (
          <div className="space-y-2 rounded-lg border border-[var(--border-default)] p-2.5">
            <div className="font-medium">Move them in one go</div>
            {has("upline") && (
              <div>
                <Label htmlFor="deactivate-upper">New upper approver for the listed accounts</Label>
                <Select id="deactivate-upper" value={upper} onChange={(e) => setUpper(e.target.value)}>
                  <option value="">Keep</option>
                  {approverChoices.filter((c) => c !== name && c !== `mcp:${name}`).map((c) => (
                    <option key={c} value={c}>
                      {c}
                    </option>
                  ))}
                </Select>
              </div>
            )}
            {(has("schedule") || has("rule")) && (
              <div>
                <Label htmlFor="deactivate-owner">
                  {kind === "user" ? "New Run as for the listed schedules" : "New Run-as token for the listed schedules and rules"}
                </Label>
                <Select id="deactivate-owner" value={owner} onChange={(e) => setOwner(e.target.value)}>
                  <option value="">Keep</option>
                  {ownerChoices.filter((c) => c !== name).map((c) => (
                    <option key={c} value={c}>
                      {c}
                    </option>
                  ))}
                </Select>
                <p className="m-0 mt-1 text-[var(--text-muted)]">
                  Your level must cover the new Run as. A schedule above its level is shown; its runs will be refused.
                </p>
              </div>
            )}
            {schedules.length > 0 && (
              <div className="space-y-1">
                {schedules.map((b) => (
                  <label key={b.target} className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={stop.includes(b.target)}
                      onChange={(e) =>
                        setStop((prev) => (e.target.checked ? [...prev, b.target] : prev.filter((x) => x !== b.target)))
                      }
                    />
                    Stop {b.target} instead
                  </label>
                ))}
              </div>
            )}
            {has("pending") && (
              <label className="flex items-center gap-2">
                <input type="checkbox" checked={passOn} onChange={(e) => setPassOn(e.target.checked)} />
                Pass pending approvals on up the chain
              </label>
            )}
            {has("delegation") && (
              <label className="flex items-center gap-2">
                <input type="checkbox" checked={endDelegations} onChange={(e) => setEndDelegations(e.target.checked)} />
                End these delegations
              </label>
            )}
            {has("ai_approver") && (
              <label className="flex items-center gap-2">
                <input type="checkbox" checked={aiOff} onChange={(e) => setAiOff(e.target.checked)} />
                Switch its AI approver off
              </label>
            )}
            <Button size="sm" variant="primary" onClick={() => void move()} disabled={busy} data-testid="deactivate-move">
              Move them
            </Button>
          </div>
        )}
        {done.length > 0 && (
          <div className="space-y-1" data-testid="deactivate-done">
            <div className="font-medium">Moved</div>
            {done.map((d, i) => (
              <div key={i}>
                <Badge tone={d.within === false ? "warn" : "neutral"}>{describe(d)}</Badge>
              </div>
            ))}
          </div>
        )}
        <FieldError message={error} />
      </div>
    </Dialog>
  );
}
