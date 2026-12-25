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

export function aiApproverHref(tab?: "history"): string {
  return tab ? `#settings/aiapprover?tab=${tab}` : "#settings/aiapprover";
}

/**
 * The one link to Settings → AI approver: a link for people who may change it (`settings.manage`),
 * plain text for everyone else.
 */
export function AiApproverLink({ tab, children = "AI approver settings", className }: { tab?: "history"; children?: ReactNode; className?: string }) {
  if (!sessionHas("settings.manage")) return <span className={className}>{children}</span>;
  return (
    <a className={className ?? "text-[var(--accent)] hover:underline"} href={aiApproverHref(tab)} data-testid="ai-approver-link">
      {children}
    </a>
  );
}
