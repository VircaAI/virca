// SPDX-License-Identifier: AGPL-3.0-only

import { Popover } from "@astryxdesign/core/Popover";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Bell } from "lucide-react";
import { useState } from "react";
import { ErrorNotice } from "../../components/ui/ErrorNotice";
import { api } from "../../api/client";
import type { FeedResponse, MeResponse } from "../../api/types";
import { Badge } from "../../components/ui/Badge";
import { ago } from "../../lib/format";
import { navigate } from "../../router/hashRouter";

export function NotificationBell({ me }: { me: MeResponse }) {
  const canNotify = me.permissions.includes("notify.self");
  const queryClient = useQueryClient();
  const [open, setOpen] = useState(false);
  const [markError, setMarkError] = useState("");

  const feed = useQuery({
    queryKey: ["me-feed"],
    queryFn: () => api.get<FeedResponse>("/api/me/feed?latest=true&limit=15"),
    enabled: canNotify,
    refetchInterval: 60_000,
  });

  if (!canNotify) return null;

  const unread = feed.data?.unread ?? 0;
  const badge = unread > 99 ? "99+" : String(unread);

  async function handleOpenChange(next: boolean) {
    setOpen(next);
    if (next) {
      const latest = (await feed.refetch()).data ?? feed.data;
      if (latest && latest.next_since > latest.read_upto) {
        try {
          await api.post("/api/me/feed/read", { upto: latest.next_since });
        } catch (e) {
          // The server still counts them unread; keep the badge and say why.
          setMarkError(`Could not mark notifications read: ${e instanceof Error ? e.message : "unknown error"}`);
          return;
        }
        setMarkError("");
        queryClient.setQueryData<FeedResponse>(["me-feed"], (old) =>
          old ? { ...old, unread: 0, read_upto: latest.next_since } : old,
        );
      }
    }
  }

  return (
    <Popover isOpen={open} onOpenChange={(next) => void handleOpenChange(next)}
      placement="below" alignment="end" width="min(92vw, 24rem)" label="Notifications"
      hasEscapeDismiss hasLightDismiss content={
        <>
          <div className="flex items-center justify-between border-b border-[var(--border-default)] pb-2 mb-2">
            <span className="text-xs font-semibold text-[var(--text-primary)]">Notifications</span>
            <button
              type="button"
              className="text-xs text-[var(--accent-ink)] hover:underline cursor-pointer"
              onClick={() => {
                setOpen(false);
                navigate("#account/notifications");
              }}
            >
              Settings
            </button>
          </div>
          {markError && <ErrorNotice className="mb-2">{markError}</ErrorNotice>}
          <div className="max-h-80 overflow-y-auto divide-y divide-[var(--border-default)]">
            {feed.isError && !feed.data ? (
              <ErrorNotice onRetry={() => void feed.refetch()}>
                Could not load notifications: {feed.error instanceof Error ? feed.error.message : "unknown error"}
              </ErrorNotice>
            ) : !feed.data || feed.data.events.length === 0 ? (
              <p className="py-6 text-center text-xs text-[var(--text-muted)] m-0">
                Nothing yet. What concerns you shows up here.
              </p>
            ) : (
              feed.data.events.map((ev) => (
                <button
                  key={ev.id}
                  type="button"
                  onClick={() => {
                    setOpen(false);
                    if (ev.link) navigate(ev.link);
                  }}
                  className="w-full text-left flex items-start gap-2 py-2 px-1.5 rounded hover:bg-[var(--bg-subtle)] cursor-pointer"
                >
                  <Badge tone={ev.level === "critical" ? "danger" : ev.level === "warning" ? "warn" : "neutral"}>
                    {ev.kind}
                  </Badge>
                  <span className="flex-1 text-xs text-[var(--text-primary)] leading-snug">
                    {ev.title}
                    {ev.count && ev.count > 1 ? ` ×${ev.count}` : ""}
                  </span>
                  <span className="text-[11px] text-[var(--text-muted)] whitespace-nowrap">{ago(ev.ms)}</span>
                </button>
              ))
            )}
          </div>
        </>
      }>
      {(trigger) => (
        <button
          {...trigger}
          type="button"
          aria-label={unread > 0 ? `Notifications, ${badge} unread` : "Notifications"}
          className="inline-flex h-[var(--control-h-sm)] min-w-[var(--control-h-sm)] gap-1 px-1.5 items-center justify-center rounded-[var(--r-md)] border border-[var(--line-default)] bg-[var(--bg-surface)] text-[var(--ink-2)] hover:bg-[var(--bg-hover)] hover:text-[var(--ink-1)] cursor-pointer"
        >
          <Bell className="size-[14px]" />
          {unread > 0 && (
            <span
              data-testid="bell-unread"
              aria-hidden="true"
              className="flex min-w-[16px] h-[16px] items-center justify-center rounded-full bg-[var(--major-cta-bg)] px-1 text-[10px] leading-none font-bold text-[var(--major-cta-ink)]"
            >
              {badge}
            </span>
          )}
        </button>
      )}
    </Popover>
  );
}
