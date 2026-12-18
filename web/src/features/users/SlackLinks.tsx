// SPDX-License-Identifier: AGPL-3.0-only

import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { refreshMapping, useSlackLinks } from "../../api/chat";
import { api } from "../../api/client";
import { Button } from "../../components/ui/Button";
import { FieldError } from "../../components/ui/Input";
import { ago, when } from "../../lib/format";

export function SlackLinks({ compact = false }: { compact?: boolean }) {
  const client = useQueryClient();
  const links = useSlackLinks();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function unlink(username: string) {
    setBusy(true);
    setError("");
    try {
      await api.del("/api/chat/links/" + encodeURIComponent(username));
      await refreshMapping(client);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Unlink failed");
    } finally {
      setBusy(false);
    }
  }
  const rows = [...(links.data?.links ?? [])].sort((a, b) => a.username.localeCompare(b.username));
  return (
    <div className="overflow-auto">
      <FieldError message={error} />
      {links.isLoading ? (
        "Loading…"
      ) : !rows.length ? (
        <p>{compact ? "Nobody linked yet. Run /virca login in Slack." : "No linked Slack accounts yet."}</p>
      ) : (
        <table className="virca-table">
          <thead>
            <tr>
              <th>VIRCA user</th>
              <th>Slack user</th>
              {!compact && <th>Linked by</th>}
              <th>Linked</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.username}>
                <td>{row.username}</td>
                <td>
                  {!compact && row.display_name} <code>{row.slack_user}</code>
                  {!compact && <div className="text-xs text-[var(--ink-2)]">{row.slack_email}</div>}
                </td>
                {!compact && <td>{row.linked_by || "—"}</td>}
                <td title={when(row.linked_ms)}>{ago(row.linked_ms)}</td>
                <td className="text-right">
                  <Button size="sm" disabled={busy} onClick={() => unlink(row.username)}>
                    Unlink
                  </Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
