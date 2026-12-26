// SPDX-License-Identifier: AGPL-3.0-only

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../../api/client";
import { Button } from "../../components/ui/Button";
import { Dialog } from "../../components/ui/Dialog";
import { FieldError } from "../../components/ui/Input";
import { useToast } from "../../components/ui/Toast";

interface Blocker {
  what: string;
  href: string;
}

/**
 * Deletes a disabled user. What still depends on them is listed with links (reassign it first);
 * history keeps their name.
 */
export function DeleteUserDialog({ username, onClose }: { username: string | null; onClose: () => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const check = useQuery({
    queryKey: ["governance", "user-delete-check", username],
    queryFn: () => api.get<{ blockers: Blocker[] }>(`/api/users/${encodeURIComponent(username ?? "")}/delete-check`),
    enabled: !!username,
  });
  const blockers = check.data?.blockers ?? [];
  const del = useMutation({
    mutationFn: () => api.del(`/api/users/${encodeURIComponent(username ?? "")}`),
    onSuccess: () => {
      toast.push(`User ${username} deleted.`, "ok");
      for (const k of [["governance", "users"], ["governance", "approvers"], ["governance", "starter-accounts"]]) void qc.invalidateQueries({ queryKey: k });
      onClose();
    },
  });
  return (
    <Dialog
      open={!!username}
      onOpenChange={(v) => {
        if (!v && !del.isPending) onClose();
      }}
      title={`Delete user ${username ?? ""}?`}
      description={
        blockers.length
          ? "It cannot be deleted while these still depend on the user. Reassign them first:"
          : "The account, its sessions, its own upper approver, Slack link, notification preferences and personal settings are removed. The audit log, runs, authors and decided approvals keep the name. This cannot be undone."
      }
      footer={
        <>
          <Button variant="secondary" disabled={del.isPending} onClick={onClose}>
            Cancel
          </Button>
          <Button variant="danger" disabled={del.isPending || !check.data || blockers.length > 0} onClick={() => del.mutate()}>
            {del.isPending ? "Deleting..." : "Delete user"}
          </Button>
        </>
      }
    >
      {blockers.length > 0 && (
        <ul className="m-0 pl-4 text-xs" data-testid="user-delete-blockers">
          {blockers.map((b, i) => (
            <li key={i}>
              <a className="text-[var(--accent)] hover:underline" href={b.href} onClick={onClose}>
                {b.what}
              </a>
            </li>
          ))}
        </ul>
      )}
      <FieldError message={del.error instanceof Error ? del.error.message : undefined} />
    </Dialog>
  );
}
