// SPDX-License-Identifier: AGPL-3.0-only

import { useIsMutating, useMutation, useQueryClient } from "@tanstack/react-query";
import { useId, useState } from "react";
import { ApiError, api } from "../../api/client";
import { Button } from "../../components/ui/Button";
import { Dialog } from "../../components/ui/Dialog";
import { FieldError, Label, Textarea } from "../../components/ui/Input";
import { useToast } from "../../components/ui/Toast";
import { BUTTON_LABELS } from "../../contracts";
import type { DeployRequestSummary } from "./DeployDetailPane";

interface Result {
  results?: { name: string; status: string; reason?: string }[];
}

/** What a decision names: the request or bundle, and for a bundle the requests on screen and its version. */
interface Scope {
  target: string;
  expected_ids?: string[];
  bundle_version?: string;
}

function sameScope(a: Scope, b: Scope) {
  return (
    a.target === b.target &&
    a.bundle_version === b.bundle_version &&
    (a.expected_ids ?? []).join("\n") === (b.expected_ids ?? []).join("\n")
  );
}

/**
 * The server refused a decision because what was shown is not what there is now: the bundle
 * changed or was decided (409), or this person may no longer decide it (403).
 */
function isOutdated(e: unknown): e is ApiError {
  return e instanceof ApiError && (e.status === 409 || e.status === 403);
}

export function DeployActions({
  items,
  inline = false,
  blocked = false,
  onResult,
  onMutated,
}: {
  items: DeployRequestSummary[];
  inline?: boolean;
  blocked?: boolean;
  onResult?: (message: string) => void;
  onMutated?: () => void;
}) {
  const client = useQueryClient();
  const toast = useToast();
  const reasonId = useId();
  const [note, setNote] = useState("");
  const bundle = items.length > 1;
  const eligible = items.filter((d) => d.status === "pending" && d.can_decide);
  const version = items[0].bundle_version;
  // The server sends a bundle version only for a bundle that can be decided as one; files of one
  // bundle that do not all carry the same version are decided one at a time.
  const batchable = !bundle || (version !== undefined && items.every((d) => d.bundle_version === version));
  // A bundle decision names exactly the requests on screen, so nothing a search or filter hides is
  // decided. The server refuses it (409 bundle_scope_mismatch) once the bundle is not what was shown.
  const shown: Scope = bundle
    ? {
        target: "bundle/" + encodeURIComponent(items[0].bundle),
        expected_ids: eligible.map((d) => d.id),
        bundle_version: version,
      }
    : { target: encodeURIComponent(items[0].id) };
  // What the reject dialog decides, fixed when it opened, so a list read again meanwhile cannot change it.
  const [rejecting, setRejecting] = useState<Scope | null>(null);
  // Default: refuse only this action group. Checked: the file content itself is wrong.
  const [rejectFile, setRejectFile] = useState(false);
  const changed = rejecting !== null && !sameScope(rejecting, shown);
  const mutationKey = ["deploy-decision", items[0].bundle || items[0].id];
  const busy = useIsMutating({ mutationKey }) > 0;
  const refresh = () =>
    Promise.all(
      [
        ["deploy-request"],
        ["decisions", "deploy-requests"],
        ["decisions", "mine"],
        ["overview"],
        ["fleet", "action-groups"],
      ].map((queryKey) => client.invalidateQueries({ queryKey })),
    );
  const decision = useMutation({
    mutationKey,
    mutationFn: ({ approve, scope }: { approve: boolean; scope: Scope }) => {
      const { target, ...named } = scope;
      return api.post<Result>(`/api/deploy-requests/${target}/decide`, {
        approve,
        note: approve ? "" : note.trim(),
        ...(!approve && rejectFile ? { reject_file: true } : {}),
        ...named,
      });
    },
    onMutate: () => onResult?.(""),
    onError: async (error) => {
      if (!isOutdated(error)) return;
      setRejecting(null);
      onResult?.(error.message);
      toast.push(error.message, "error");
      await refresh();
    },
    onSuccess: async (result, { approve }) => {
      setRejecting(null);
      setNote("");
      const failed = result.results?.filter((r) => !["deployed", "rejected"].includes(r.status)) ?? [];
      const message = failed.length
        ? `${failed.length} not decided: ${failed.map((f) => `${f.name} (${f.reason || f.status})`).join(", ")}`
        : "";
      if (message) {
        onResult?.(message);
        toast.push(message, "error");
      } else toast.push(approve ? "Deployed" : "Deploy request rejected", approve ? "ok" : "info");
      await refresh();
      onMutated?.();
    },
  });
  // A refused decision is reported through onResult and the toast, beside the refreshed list.
  const error = isOutdated(decision.error) ? undefined : decision.error?.message;
  if (!eligible.length) return null;
  if (!batchable)
    return (
      <p className="m-0 text-xs text-[var(--ink-3)]">
        These files cannot be decided together; open each one to decide it.
      </p>
    );
  return (
    <div className="space-y-1">
      <div className="flex flex-wrap items-center gap-2">
        <Button
          size={inline ? "sm" : "md"}
          variant={inline ? "secondary" : "primary"}
          disabled={busy || blocked}
          onClick={() => decision.mutate({ approve: true, scope: shown })}
        >
          {bundle ? `${BUTTON_LABELS.DEPLOY_ALL} (${eligible.length})` : BUTTON_LABELS.DEPLOY}
        </Button>
        <Button
          size={inline ? "sm" : "md"}
          variant={inline ? "ghost" : "danger"}
          disabled={busy}
          onClick={() => {
            decision.reset();
            setNote("");
            setRejectFile(false);
            setRejecting(shown);
          }}
        >
          {bundle ? "Reject all…" : "Reject…"}
        </Button>
      </div>
      {rejecting === null && <FieldError message={error} />}
      <Dialog
        open={rejecting !== null}
        onOpenChange={(open) => {
          if (!busy && !open) setRejecting(null);
        }}
        title={bundle ? "Reject all" : "Reject"}
        description={items[0].purpose || items[0].name}
        footer={
          <>
            <Button disabled={busy} onClick={() => setRejecting(null)}>
              Cancel
            </Button>
            <Button
              variant="danger"
              disabled={busy || changed || !note.trim()}
              onClick={() => rejecting && decision.mutate({ approve: false, scope: rejecting })}
            >
              {bundle ? "Reject all" : BUTTON_LABELS.REJECT}
            </Button>
          </>
        }
      >
        <Label htmlFor={reasonId}>Reason (sent to the requester)</Label>
        <Textarea id={reasonId} value={note} onChange={(e) => setNote(e.target.value)} required />
        <p className="m-0 text-xs text-[var(--ink-3)]">
          This refuses the deploy to {bundle ? "these action groups" : items[0].action_group} only; the file version keeps its state and can be
          deployed to other groups.
        </p>
        <label className="inline-flex items-center gap-2 text-xs">
          <input type="checkbox" checked={rejectFile} onChange={(e) => setRejectFile(e.target.checked)} />
          The content itself is wrong: reject this file version
        </label>
        <FieldError
          message={changed ? "This bundle changed while this dialog was open. Cancel and review it again." : error}
        />
      </Dialog>
    </div>
  );
}
