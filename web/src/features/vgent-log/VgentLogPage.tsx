// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { hostsQueryOptions } from "../../api/queries";
import { PageLayout } from "../../components/layout/PageLayout";
import { Card, CardBody, EmptyState } from "../../components/ui/Card";
import { Input } from "../../components/ui/Input";
import type { RoutePageProps } from "../../router/routes";
import { LogViewer } from "../server-log/LogViewer";

/** One host's VGENT log, read from the host through VSERV while it is connected. The host is picked
 * on the left; #vgent-log/<virca_id> opens it. */
export function VgentLogPage({ me, route }: RoutePageProps) {
  const vid = route.segments[0] ?? "";
  const [filter, setFilter] = useState("");
  const allowed = me.permissions.includes("log.read");
  const hosts = useQuery({ ...hostsQueryOptions, enabled: allowed });
  if (!allowed) return <PageLayout archetype="fluid"><EmptyState title="Access denied" /></PageLayout>;
  const all = (hosts.data ?? []).filter((h) => h.state === "accepted").sort((a, b) => a.hostname.localeCompare(b.hostname));
  const f = filter.trim().toLowerCase();
  const shown = all.filter((h) => !f || h.hostname.toLowerCase().includes(f) || h.tags.some((t) => t.toLowerCase().includes(f)));
  const host = all.find((h) => h.virca_id === vid);
  const online = all.filter((h) => h.connected).length;
  return (
    <PageLayout archetype="fluid">
      <div className="grid gap-4 lg:grid-cols-[260px_minmax(0,1fr)]">
        <Card>
          <CardBody className="space-y-2 p-3">
            <Input aria-label="Filter hosts" placeholder="Host or tag" value={filter} onChange={(e) => setFilter(e.target.value)} />
            <p className="m-0 text-xs text-[var(--text-muted)]">
              {online} of {all.length} hosts connected
            </p>
            <nav aria-label="Hosts" className="max-h-[70vh] overflow-y-auto">
              {shown.map((h) => {
                const active = h.virca_id === vid;
                return (
                  <a
                    key={h.virca_id}
                    href={`#vgent-log/${encodeURIComponent(h.virca_id)}`}
                    aria-current={active ? "page" : undefined}
                    title={h.connected ? h.hostname : `${h.hostname} is offline: its log cannot be read`}
                    className={`flex items-center gap-2 rounded px-2 py-1.5 text-sm ${
                      active ? "bg-[var(--accent-soft)] font-semibold text-[var(--accent)]" : "hover:bg-[var(--surface-2)]"
                    } ${h.connected ? "" : "text-[var(--text-muted)]"}`}
                  >
                    <span
                      aria-hidden
                      className={`h-2 w-2 shrink-0 rounded-full ${h.connected ? "bg-[var(--ok)]" : "bg-[var(--border-default)]"}`}
                    />
                    <span className="truncate">{h.hostname}</span>
                    {!h.connected && <span className="ml-auto text-[10px]">offline</span>}
                  </a>
                );
              })}
              {hosts.data && !shown.length && <p className="m-0 p-2 text-xs text-[var(--text-muted)]">No hosts.</p>}
            </nav>
          </CardBody>
        </Card>
        {!host ? (
          <EmptyState title="Pick a host" description="Choose a host on the left to read its VGENT log (vgent.log.<date> on that host)." />
        ) : !host.connected ? (
          <EmptyState title={`${host.hostname} is offline`} description="A VGENT log stays on its host; it can be read while the host is connected." />
        ) : (
          <LogViewer
            endpoint={`/api/hosts/${encodeURIComponent(host.virca_id)}/log`}
            title={`VGENT Log · ${host.hostname}`}
            description={
              <>
                {host.hostname}'s VGENT log (vgent.log.&lt;date&gt; on the host), read from the host through VSERV. Newest
                lines first; Older goes on into earlier days. Times are shown in your browser's time zone.
              </>
            }
          />
        )}
      </div>
    </PageLayout>
  );
}
