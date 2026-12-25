// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { api } from "../../api/client";
import { sessionHas } from "../../lib/session";

/** Who the AI approver is (`GET /api/ai-approver/who`, any viewer). */
export function useAiApprover(enabled = true): { enabled: boolean; token: string } | undefined {
  return useQuery({
    queryKey: ["ai-approver", "who"],
    queryFn: () => api.get<{ enabled: boolean; token: string }>("/api/ai-approver/who"),
    staleTime: 60_000,
    enabled,
  }).data;
}

/** Whether `principal` (`mcp:<token>` or a token name) is the configured AI approver. */
export function isAiApprover(who: { token: string } | undefined, principal: string | null | undefined): boolean {
  return Boolean(who?.token && principal && principal.replace(/^mcp:/, "") === who.token);
}

export function aiApproverHref(tab?: "history", token?: string): string {
  const q = new URLSearchParams();
  if (tab) q.set("tab", tab);
  if (token) q.set("token", token);
  const qs = q.toString();
  return `#ai-approver${qs ? `?${qs}` : ""}`;
}

/**
 * The one link to Settings → AI approver: a link for people who may change it (`settings.manage`),
 * plain text for everyone else.
 */
export function AiApproverLink({ tab, token, children = "AI approver settings", className }: {
  tab?: "history";
  /** Preselect this token in the AI approver picker (saved only on Save). */
  token?: string;
  children?: ReactNode;
  className?: string;
}) {
  if (!sessionHas("settings.manage")) return <span className={className}>{children}</span>;
  return (
    <a className={className ?? "text-[var(--accent)] hover:underline"} href={aiApproverHref(tab, token)} data-testid="ai-approver-link">
      {children}
    </a>
  );
}
