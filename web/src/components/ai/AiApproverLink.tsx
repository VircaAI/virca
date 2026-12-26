// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { api } from "../../api/client";
import { sessionHas } from "../../lib/session";

/** The ai-supervisor tokens and whether each one's AI approver is on. */
export interface AiApproverWho {
  tokens: { name: string; enabled: boolean }[];
}

/** The AI approver tokens (`GET /api/ai-approver/who`, any viewer). */
export function useAiApprover(enabled = true): AiApproverWho | undefined {
  return useQuery({
    queryKey: ["ai-approver", "who"],
    queryFn: () => api.get<AiApproverWho>("/api/ai-approver/who"),
    staleTime: 60_000,
    enabled,
  }).data;
}

/**
 * Whether `principal` (`mcp:<token>` or a token name) can be an AI approver (an ai-supervisor
 * token): `true` when its AI approver is on, `false` when off, `undefined` when it cannot be one.
 */
export function aiApproverOn(who: AiApproverWho | undefined, principal: string | null | undefined): boolean | undefined {
  if (!who || !principal) return undefined;
  return who.tokens.find((t) => t.name === principal.replace(/^mcp:/, ""))?.enabled;
}

/** Whether `principal` is an AI approver token that is on. */
export function isAiApprover(who: AiApproverWho | undefined, principal: string | null | undefined): boolean {
  return aiApproverOn(who, principal) === true;
}

/** The AI approver page, or with `tab: "history"` the AI Approver Decisions log, filtered to `token`. */
export function aiApproverHref(tab?: "history", token?: string): string {
  const q = new URLSearchParams();
  if (token) q.set("token", token);
  const qs = q.toString();
  return `#${tab === "history" ? "ai-approver-decisions" : "ai-approver"}${qs ? `?${qs}` : ""}`;
}

/**
 * The one link to Settings → AI approver: a link for people who may change it (`settings.manage`),
 * plain text for everyone else.
 */
export function AiApproverLink({ tab, token, children = "AI approver settings", className }: {
  tab?: "history";
  /** Select this token on the AI approver page. */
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
