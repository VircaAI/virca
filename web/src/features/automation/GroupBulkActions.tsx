// SPDX-License-Identifier: AGPL-3.0-only

import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "../../api/client";
import type { MeResponse } from "../../api/types";
import { Button } from "../../components/ui/Button";
import { ConfirmDialog, Dialog } from "../../components/ui/Dialog";
import { Label, Textarea } from "../../components/ui/Input";
import { useToast } from "../../components/ui/Toast";
import type { GroupStatus } from "./FunctionGroups";

/** A selected file in the one-group view, with its status in that group. */
export interface BulkRow {
  name: string;
  os: string;
  version: number;
  state: string;
  g?: GroupStatus;
}

type Action = "deploy" | "cancel" | "undeploy";

/** Why a row cannot take `action` (null: it can). */
export function skipReason(action: Action, r: BulkRow, me: string): string | null {
  const deployed = r.g?.deployed?.version ?? 0;
  if (action === "deploy") {
    if (r.g?.pending) return `v${r.g.pending.version} is already pending`;
    if (r.version <= deployed) return `v${deployed} is already deployed`;
    return null;
  }
  if (action === "cancel") {
    if (!r.g?.pending) return "no pending request";
    if (r.g.pending.by !== me) return `requested by ${r.g.pending.by}`;
    return null;
  }
  return deployed ? null : "not deployed";
}

interface Outcome {
  done: string[];
  skipped: string[];
  failed: string[];
}

function summary(o: Outcome): string {
  const parts = [`done ${o.done.length}`];
  if (o.skipped.length) parts.push(`skipped ${o.skipped.length} (${o.skipped.join("; ")})`);
  if (o.failed.length) parts.push(`failed ${o.failed.length} (${o.failed.join("; ")})`);
  return parts.join(", ");
}

const err = (e: unknown) => (e instanceof Error ? e.message : String(e));

/**
 * The sticky bar of the one-group view for the selected files: Request deploy (one bundle, so the
 * decider can decide them together), Cancel my requests and Undeploy. Each item is its own request
 * and audited as usual; one that fails does not undo the others.
 */
export function GroupBulkActions({
  me,
  group,
  rows,
  onDone,
}: {
  me: MeResponse;
  group: string;
  rows: BulkRow[];
  onDone: () => void;
}) {
  const qc = useQueryClient();
  const toast = useToast();
  const [open, setOpen] = useState<Action | null>(null);
  const [purpose, setPurpose] = useState("");
  const [force, setForce] = useState(false);
  const [busy, setBusy] = useState(false);
  const [usedBy, setUsedBy] = useState<Record<string, string[]>>({});
  const [result, setResult] = useState<string | null>(null);
  const can = (p: string) => me.permissions.includes(p);
  const ok = (a: Action) => rows.filter((r) => skipReason(a, r, me.username) === null);
  const skipped = (a: Action) => rows.flatMap((r) => (skipReason(a, r, me.username) ? [`${r.name}: ${skipReason(a, r, me.username)}`] : []));

  const finish = (o: Outcome) => {
    const text = summary(o);
    setResult(text);
    toast.push(text, o.failed.length ? "error" : "ok");
    for (const k of [["functions"], ["function-detail"], ["decisions", "deploy-requests"], ["overview"]]) void qc.invalidateQueries({ queryKey: k });
    setOpen(null);
    if (!o.failed.length) onDone();
  };

  async function run(a: Action) {
    setBusy(true);
    const o: Outcome = { done: [], skipped: skipped(a), failed: [] };
    if (a === "deploy") {
      // One bundle: the requests are decided together (Deploy all / Reject all) or one by one.
      const bundle = `group:${group}:${Date.now()}`;
      for (const r of ok(a)) {
        try {
          await api.post("/api/deploy-requests", {
            name: r.name, os: r.os, version: r.version, base_version: r.g?.deployed?.version ?? 0,
            action_group: group, purpose: purpose.trim(), bundle,
          });
          o.done.push(r.name);
        } catch (e) {
          o.failed.push(`${r.name}: ${err(e)}`);
        }
      }
    } else if (a === "cancel") {
      for (const r of ok(a)) {
        try {
          await api.post(`/api/deploy-requests/${encodeURIComponent(r.g!.pending!.id)}/cancel`, {});
          o.done.push(r.name);
        } catch (e) {
          o.failed.push(`${r.name}: ${err(e)}`);
        }
      }
    } else {
      try {
        const res = await api.post<{ files: { name: string; ok: boolean; used_by: string[] }[] }>(
          `/api/action-groups/${encodeURIComponent(group)}/undeploy`,
          { names: ok(a).map((r) => r.name), force },
        );
        for (const f of res.files) {
          if (f.ok || force) o.done.push(f.name);
          else o.skipped.push(`${f.name}: imported by ${f.used_by.join(", ")}`);
        }
      } catch (e) {
        o.failed.push(err(e));
      }
    }
    setBusy(false);
    finish(o);
  }

  async function openUndeploy() {
    setForce(false);
    setUsedBy({});
    setOpen("undeploy");
    try {
      const res = await api.post<{ files: { name: string; used_by: string[] }[] }>(
        `/api/action-groups/${encodeURIComponent(group)}/undeploy`,
        { names: ok("undeploy").map((r) => r.name), dry_run: true },
      );
      setUsedBy(Object.fromEntries(res.files.filter((f) => f.used_by.length).map((f) => [f.name, f.used_by])));
    } catch {
      // The real undeploy reports the same check per file.
    }
  }

  const SkipList = ({ a }: { a: Action }) =>
    skipped(a).length ? (
      <div className="text-xs">
        <div className="font-semibold">Skipped</div>
        <ul className="m-0 pl-4 text-[var(--ink-3)]">{skipped(a).map((s) => <li key={s}>{s}</li>)}</ul>
      </div>
    ) : null;

  return (
    <>
      <div
        className="sticky top-0 z-10 flex flex-wrap items-center gap-2 rounded-lg border border-[var(--accent-border)] bg-[var(--accent-soft)] px-3 py-2 text-xs"
        data-testid="bulk-bar"
      >
        <span className="font-semibold">{rows.length} selected</span>
        {can("deploy.request") && (
          <Button size="sm" variant="primary" disabled={!ok("deploy").length} onClick={() => { setPurpose(""); setOpen("deploy"); }}>
            Request deploy ({ok("deploy").length})
          </Button>
        )}
        <Button size="sm" variant="secondary" disabled={!ok("cancel").length} onClick={() => setOpen("cancel")}>
          Cancel my requests ({ok("cancel").length})
        </Button>
        {can("function.undeploy") && (
          <Button size="sm" variant="danger" disabled={!ok("undeploy").length} onClick={() => void openUndeploy()}>
            Undeploy ({ok("undeploy").length})
          </Button>
        )}
        {result && <span className="text-[var(--ink-2)]" data-testid="bulk-result">{result}</span>}
      </div>

      <Dialog
        open={open === "deploy"}
        onOpenChange={(v) => !v && !busy && setOpen(null)}
        title={`Request deploy to ${group}`}
        description={`${ok("deploy").length} file(s), sent as one bundle so the decider can deploy or reject them together.`}
        footer={
          <>
            <Button variant="secondary" disabled={busy} onClick={() => setOpen(null)}>Cancel</Button>
            <Button variant="primary" disabled={busy || !purpose.trim()} onClick={() => void run("deploy")}>
              {busy ? "Requesting…" : "Request deploy"}
            </Button>
          </>
        }
      >
        <div className="space-y-2">
          <ul className="m-0 pl-4 text-xs font-mono">{ok("deploy").map((r) => <li key={r.name}>{r.name} v{r.version}</li>)}</ul>
          <Label htmlFor="bulk-purpose">Purpose (for all of them)</Label>
          <Textarea id="bulk-purpose" value={purpose} onChange={(e) => setPurpose(e.target.value)} />
          <SkipList a="deploy" />
        </div>
      </Dialog>

      <ConfirmDialog
        open={open === "cancel"}
        onOpenChange={(v) => !v && !busy && setOpen(null)}
        title="Cancel my deploy requests"
        description={`Withdraws ${ok("cancel").length} pending request(s) you made for ${group}.`}
        confirmLabel="Cancel requests"
        busy={busy}
        onConfirm={() => void run("cancel")}
      >
        <SkipList a="cancel" />
      </ConfirmDialog>

      <ConfirmDialog
        open={open === "undeploy"}
        onOpenChange={(v) => !v && !busy && setOpen(null)}
        title={`Undeploy from ${group}`}
        description="The group's hosts stop having these files at their next sync."
        confirmLabel="Undeploy"
        busy={busy}
        onConfirm={() => void run("undeploy")}
      >
        <ul className="m-0 pl-4 text-xs font-mono">
          {ok("undeploy").map((r) => (
            <li key={r.name}>
              {r.name}
              {usedBy[r.name] && <span className="font-sans text-[var(--warn-ink)]"> · imported by {usedBy[r.name].join(", ")}</span>}
            </li>
          ))}
        </ul>
        {Object.keys(usedBy).length > 0 && (
          <label className="mt-2 inline-flex items-center gap-2 text-xs">
            <input type="checkbox" checked={force} onChange={(e) => setForce(e.target.checked)} />
            Undeploy even the files ActionBooks in {group} import (those books will fail)
          </label>
        )}
        <SkipList a="undeploy" />
      </ConfirmDialog>
    </>
  );
}
