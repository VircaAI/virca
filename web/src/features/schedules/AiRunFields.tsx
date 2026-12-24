// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery } from "@tanstack/react-query";
import { useMemo } from "react";
import { api } from "../../api/client";
import type { MeResponse } from "../../api/types";
import { Label, Select } from "../../components/ui/Input";
import type { McpTokenRecord } from "../users/ApproverDialog";

/**
 * What an AI run may do is its Run-as token's role plus an allowed severity: these fields set both,
 * for AI schedules and incident AI actions alike.
 */
export const AI_SEVERITIES: readonly { value: string; label: string }[] = [
  { value: "none", label: "None (no ActionBook or ActionFlow runs)" },
  { value: "normal", label: "Normal" },
  { value: "minor", label: "Minor" },
  { value: "warning", label: "Warning" },
  { value: "major", label: "Major" },
  { value: "critical", label: "Critical" },
];

/** A token that has not been revoked, is not past its end, and whose owner can still act. */
export function tokenLive(t: McpTokenRecord, now: number): boolean {
  return !t.revoked && !t.owner_inactive && (t.expires_ms === 0 || now < t.expires_ms);
}

/** MCP tokens `me` may choose as Run as: their own, plus admin-issued ones with tokens.manage. */
export function useRunAsTokens(me: MeResponse) {
  const canOwnTokens = me.permissions.includes("tokens.own");
  const canManageTokens = me.permissions.includes("tokens.manage");
  const myTokensQ = useQuery({
    queryKey: ["schedules", "options", "my-tokens"],
    queryFn: () => api.get<{ tokens: McpTokenRecord[] }>("/api/me/tokens"),
    enabled: canOwnTokens,
  });
  const allTokensQ = useQuery({
    queryKey: ["schedules", "options", "mcp-tokens"],
    queryFn: () => api.get<{ tokens: McpTokenRecord[] }>("/api/mcp-tokens"),
    enabled: canManageTokens,
  });
  const tokens = useMemo(() => {
    const now = Date.now();
    const out = new Map<string, McpTokenRecord>();
    for (const t of myTokensQ.data?.tokens ?? []) if (t.owner === me.username) out.set(t.name, t);
    for (const t of allTokensQ.data?.tokens ?? []) {
      if (t.owner === me.username || t.owner === "") out.set(t.name, t);
    }
    return [...out.values()].filter((t) => tokenLive(t, now));
  }, [myTokensQ.data, allTokensQ.data, me.username]);
  return { tokens, canManageTokens };
}

export function RunAsField({ id, value, onChange, tokens, canManageTokens, allowEmpty }: {
  id: string;
  value: string;
  onChange: (v: string) => void;
  tokens: McpTokenRecord[];
  canManageTokens: boolean;
  /** Offer "" (an incident action then acts as the incident processor's principal). */
  allowEmpty?: string;
}) {
  return (
    <div>
      <Label htmlFor={id}>Run as (MCP token)</Label>
      {tokens.length === 0 && !value && !allowEmpty ? (
        <p className="text-xs text-[var(--text-muted)] m-0">
          No MCP token you may choose. Create one on the{" "}
          <a className="font-medium underline" href={canManageTokens ? "#mcp" : "#account"}>
            {canManageTokens ? "MCP Tokens" : "Account"}
          </a>{" "}
          page first.
        </p>
      ) : (
        <Select id={id} value={value} onChange={(e) => onChange(e.target.value)}>
          {allowEmpty !== undefined && <option value="">{allowEmpty}</option>}
          {value && !tokens.some((t) => t.name === value) ? <option value={value}>{value}</option> : null}
          {tokens.map((t) => (
            <option key={t.name} value={t.name}>
              {t.name} ({t.role})
            </option>
          ))}
        </Select>
      )}
      <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
        The run may use what this token's role allows; approving, deploying, reviewing and marking trust never.
      </p>
    </div>
  );
}

export function AllowedSeverityField({ id, value, onChange, what }: {
  id: string;
  value: string;
  onChange: (v: string) => void;
  /** "schedule" or "rule", for the help text. */
  what: string;
}) {
  return (
    <div>
      <Label htmlFor={id}>Allowed severity</Label>
      <Select id={id} value={value} onChange={(e) => onChange(e.target.value)}>
        {AI_SEVERITIES.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </Select>
      <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
        Runs existing ActionBooks/ActionFlows up to this severity without asking each time; anything above is refused,
        and with None nothing runs. Above the approval-free level the {what} needs approval once.
      </p>
    </div>
  );
}
