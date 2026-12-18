// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery } from "@tanstack/react-query";
import { CHAT } from "../../../api/chat";
import { api } from "../../../api/client";
import { Button } from "../../../components/ui/Button";
import { Card, CardHeader, CardBody, CardTitle } from "../../../components/ui/Card";
import { FieldError } from "../../../components/ui/Input";
import { ago, when } from "../../../lib/format";

interface Failure {
  id: number;
  op: string;
  kind: string;
  ref: string;
  channel: string;
  error: string;
  failed_ms: number;
}
export function SlackDeliveryErrors() {
  const query = useQuery({
    queryKey: ["settings", "chat", "errors"],
    queryFn: () => api.get<{ errors: Failure[] }>(CHAT + "/errors"),
  });
  const rows = [...(query.data?.errors ?? [])].sort((a, b) => b.failed_ms - a.failed_ms).slice(0, 50);
  return (
    <Card>
      <CardHeader>
        <CardTitle>Recent delivery failures</CardTitle>
        <Button size="sm" onClick={() => void query.refetch()} disabled={query.isFetching}>
          Refresh
        </Button>
      </CardHeader>
      <CardBody className="overflow-auto">
        <FieldError message={query.error?.message} />
        {query.isLoading ? (
          "Loading…"
        ) : !rows.length ? (
          "No recent delivery failures."
        ) : (
          <table className="virca-table">
            <thead>
              <tr>
                <th>When</th>
                <th>Type</th>
                <th>Channel</th>
                <th>Error</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id}>
                  <td title={when(r.failed_ms)}>{ago(r.failed_ms)}</td>
                  <td>
                    {r.op} · {r.kind} {r.ref}
                  </td>
                  <td className="font-mono">{r.channel || "—"}</td>
                  <td className="break-all text-[var(--major-ink)]">{r.error}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </CardBody>
    </Card>
  );
}
