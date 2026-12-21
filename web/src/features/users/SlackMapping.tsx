// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { LinkRequest } from "../../api/chat";
import { api } from "../../api/client";
import type { UserRecord } from "../../api/types";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle } from "../../components/ui/Card";
import { FieldError } from "../../components/ui/Input";
import { ago, when } from "../../lib/format";
import type { RoleDef } from "./ApproverDialog";
import { InviteBanner, type OneTimeResult } from "./InviteBanner";
import { SlackAssignmentForm } from "./SlackAssignmentForm";
import { SlackLinks } from "./SlackLinks";

interface Props {
  users: UserRecord[];
  roles: RoleDef[];
  jump: boolean;
  canConfigure: boolean;
  result: OneTimeResult | null;
  onResult: (result: OneTimeResult | null) => void;
}
export function SlackMapping({ users, roles, jump, canConfigure, result, onResult }: Props) {
  const ref = useRef<HTMLDivElement>(null);
  const [selected, setSelected] = useState<LinkRequest>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const queue = useQuery({
    queryKey: ["slack", "requests"],
    queryFn: () => api.get<{ requests: LinkRequest[] }>("/api/chat/link-requests"),
  });
  const requests = [...(queue.data?.requests ?? [])].sort((a, b) => b.requested_ms - a.requested_ms);
  useEffect(() => {
    if (jump && !queue.isLoading) ref.current?.scrollIntoView?.({ behavior: "smooth", block: "start" });
  }, [jump, queue.isLoading]);
  async function dismiss(id: string) {
    setBusy(true);
    setError("");
    try {
      await api.del("/api/chat/link-requests/" + encodeURIComponent(id));
      await queue.refetch();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not dismiss request");
    } finally {
      setBusy(false);
    }
  }
  return (
    <div ref={ref}>
      <Card>
        <CardHeader>
          <div className="space-y-1">
            <CardTitle>Slack mapping</CardTitle>
            <p className="text-xs text-[var(--ink-2)]">
              Link Slack members to VIRCA accounts, review access requests or ask teammates to run{" "}
              <code>/virca login</code> in Slack.
            </p>
          </div>
          {canConfigure && (
            <a href="#settings/chat" className="text-xs text-[var(--accent-ink)]">
              Settings → Chat
            </a>
          )}
        </CardHeader>
        <CardBody className="space-y-4 text-[var(--ink-2)] accent-[var(--accent)]">
          {result && <InviteBanner result={result} dismiss={() => onResult(null)} />}
          <section className="space-y-2">
            <h3 className="section-title">Pending access requests</h3>
            {queue.isLoading ? (
              "Loading…"
            ) : !requests.length ? (
              "No pending access requests."
            ) : (
              <div className="overflow-auto">
                <table className="virca-table">
                  <thead>
                    <tr>
                      <th>Slack member</th>
                      <th>Email</th>
                      <th>Note</th>
                      <th>Requested</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {requests.map((r) => (
                      <tr key={r.slack_user}>
                        <td>
                          {r.display_name} <code>{r.slack_user}</code>
                        </td>
                        <td>{r.slack_email || "—"}</td>
                        <td>{r.note || "—"}</td>
                        <td title={when(r.requested_ms)}>{ago(r.requested_ms)}</td>
                        <td>
                          <div className="flex justify-end gap-2">
                            <Button
                              size="sm"
                              disabled={busy}
                              onClick={() => {
                                setSelected({ ...r });
                                setError("");
                              }}
                            >
                              Assign
                            </Button>
                            <Button size="sm" disabled={busy} onClick={() => dismiss(r.slack_user)}>
                              Dismiss
                            </Button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <FieldError message={error} />
          </section>
          <div className="pt-4 border-t border-[var(--line-default)]">
            <SlackAssignmentForm
              users={users}
              roles={roles}
              requests={requests}
              selected={selected}
              onResult={onResult}
            />
          </div>
          <section className="space-y-2 pt-4 border-t border-[var(--line-default)]">
            <h3 className="section-title">Linked Slack accounts</h3>
            <SlackLinks />
          </section>
        </CardBody>
      </Card>
    </div>
  );
}
