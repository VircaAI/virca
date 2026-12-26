// SPDX-License-Identifier: AGPL-3.0-only

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "../../api/client";
import type { MeResponse } from "../../api/types";
import { Button } from "../../components/ui/Button";
import { useToast } from "../../components/ui/Toast";
import { ago } from "../../lib/format";

interface SyncHost {
  id: string;
  hostname: string;
  online: boolean;
  lib_state: string;
  last_seen_ms: number;
}
export interface GroupSyncResponse {
  group: string;
  total: number;
  in_sync: number;
  syncing: number;
  failed: number;
  offline: number;
  hosts: SyncHost[];
}

/** One line for the group's hosts: "0 hosts", "3 of 4 hosts in sync · 1 syncing · ⚠ 1 failed · 1 offline". */
export function syncLine(s: GroupSyncResponse): string {
  if (s.total === 0) return "0 hosts";
  const parts = [`${s.in_sync} of ${s.total} host${s.total === 1 ? "" : "s"} in sync`];
  if (s.syncing) parts.push(`${s.syncing} syncing`);
  if (s.failed) parts.push(`⚠ ${s.failed} failed`);
  if (s.offline) parts.push(`${s.offline} offline`);
  return parts.join(" · ");
}

const STATE_LABEL: Record<string, string> = { "": "not synced yet", ok: "in sync", syncing: "syncing", error: "failed", mismatch: "mismatch", invalid: "invalid" };

/**
 * How the selected group's hosts stand: each host's lib/ is synced to the group's deployed files as
 * a whole, so this is per host, not per file. Opens the host list with Resync (deploy.decide).
 */
export function GroupSync({ me, group }: { me: MeResponse; group: string }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const key = ["group-sync", group];
  const q = useQuery({ queryKey: key, queryFn: () => api.get<GroupSyncResponse>(`/api/action-groups/${encodeURIComponent(group)}/sync`) });
  const canResync = me.permissions.includes("deploy.decide");
  const canInspect = me.permissions.includes("host.inspect");
  const resync = useMutation({
    mutationFn: (host: string) => api.post<{ sent: string[]; skipped: { hostname: string; reason: string }[] }>(`/api/action-groups/${encodeURIComponent(group)}/resync`, { host }),
    onSuccess: (r) => {
      const skipped = r.skipped.map((x) => `${x.hostname} (${x.reason})`).join(", ");
      toast.push(`Resync sent to ${r.sent.length}${skipped ? `; skipped ${skipped}` : ""}.`, r.sent.length ? "ok" : "info");
      void qc.invalidateQueries({ queryKey: key });
    },
    onError: (e) => toast.push(e instanceof Error ? e.message : "Resync failed.", "error"),
  });
  if (!q.data) return null;
  const s = q.data;
  return (
    <div className="rounded-lg border border-[var(--border-default)] px-3 py-2 text-xs space-y-2" data-testid="group-sync">
      <div className="flex flex-wrap items-center gap-2">
        <button type="button" className="cursor-pointer font-medium text-[var(--accent)] hover:underline" aria-expanded={open} onClick={() => setOpen(!open)}>
          {s.group} · {syncLine(s)}
        </button>
        {s.total === 0 && <span className="text-[var(--ink-3)]">No hosts in this group yet; hosts that join get these functions automatically.</span>}
        {canResync && s.total > 0 && (
          <Button size="sm" variant="ghost" className="ml-auto" disabled={resync.isPending} onClick={() => resync.mutate("")}>
            Resync group
          </Button>
        )}
      </div>
      {open && s.total > 0 && (
        <table className="w-full text-left" data-testid="group-sync-hosts">
          <thead className="text-[var(--ink-3)]">
            <tr>
              <th className="font-medium">Host</th>
              <th className="font-medium">Connection</th>
              <th className="font-medium">Functions</th>
              <th className="font-medium">Last seen</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {s.hosts.map((h) => (
              <tr key={h.id}>
                <td className="font-mono">
                  {canInspect ? (
                    <a className="text-[var(--accent)] hover:underline" href={`#hosts/inspect/${encodeURIComponent(h.id)}`}>
                      {h.hostname}
                    </a>
                  ) : (
                    h.hostname
                  )}
                </td>
                <td>{h.online ? "online" : "offline"}</td>
                <td>{STATE_LABEL[h.lib_state] ?? h.lib_state}</td>
                <td className="text-[var(--ink-3)]">{h.last_seen_ms ? ago(h.last_seen_ms) : "—"}</td>
                <td className="text-right">
                  {canResync && (
                    <Button size="sm" variant="ghost" disabled={resync.isPending || !h.online} onClick={() => resync.mutate(h.id)}>
                      Resync
                    </Button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
