// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery } from "@tanstack/react-query";
import { useMemo } from "react";
import { api } from "../../api/client";
import type { MeResponse } from "../../api/types";
import { Label, Select } from "../../components/ui/Input";
import type { McpTokenRecord, RolesResponse } from "../users/ApproverDialog";

/**
 * What an AI run may do is its Run-as token's role plus an allowed severity: these fields set both,
 * for AI schedules and incident AI actions alike.
 */
export const AI_SEVERITIES: readonly { value: string; label: string }[] = [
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

/** What a role (or roles, comma separated) lets an AI do, in a few words. */
export function capabilities(role: string, roles: RolesResponse | undefined): { text: string; canRun: boolean } {
  const perms = new Set<string>();
  if (!Array.isArray(roles?.roles)) return { text: role, canRun: true };
  for (const r of role.split(",").map((x) => x.trim())) {
    for (const p of roles.roles.find((d) => d.name === r)?.permissions ?? []) perms.add(p);
  }
  const has = (...ps: string[]) => ps.some((p) => perms.has(p));
  const mark = (ok: boolean) => (ok ? "✓" : "✗");
  const canRun = has("run.execute");
  return {
    text: `${role} · runs ${mark(canRun)} · authoring ${mark(has("book.write", "function.write"))} · approvals ${mark(
      has("run.approve", "deploy.decide", "flow.review"),
    )} · incident close ${mark(has("incident.resolve"))}`,
    canRun,
  };
}

/** The roles and their permissions, for the capability summaries. */
export function useRoles() {
  return useQuery({ queryKey: ["roles"], queryFn: () => api.get<RolesResponse>("/api/roles") }).data;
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

export function RunAsField({ id, value, onChange, tokens, canManageTokens }: {
  id: string;
  value: string;
  onChange: (v: string) => void;
  tokens: McpTokenRecord[];
  canManageTokens: boolean;
}) {
  const roles = useRoles();
  const chosen = tokens.find((t) => t.name === value);
  const caps = chosen ? capabilities(chosen.role, roles) : null;
  return (
    <div>
      <Label htmlFor={id}>Run as (MCP token)</Label>
      {tokens.length === 0 && !value ? (
        <p className="text-xs text-[var(--text-muted)] m-0">
          No MCP token you may choose. Create one on the{" "}
          <a className="font-medium underline" href={canManageTokens ? "#mcp" : "#account"}>
            {canManageTokens ? "MCP Tokens" : "Account"}
          </a>{" "}
          page first.
        </p>
      ) : (
        <Select id={id} value={value} onChange={(e) => onChange(e.target.value)}>
          {value && !tokens.some((t) => t.name === value) ? <option value={value}>{value}</option> : null}
          {tokens.map((t) => (
            <option key={t.name} value={t.name}>
              {t.name} ({capabilities(t.role, roles).text})
            </option>
          ))}
        </Select>
      )}
      {caps && !caps.canRun && (
        <p className="mt-1 text-xs text-[var(--warn-ink)] m-0" role="note">
          This role cannot run ActionBooks/ActionFlows: the AI only inspects.
        </p>
      )}
      <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
        The AI follows the same rules as a person with this token's role. To keep it from approving, choose a role without
        approval permissions.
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
        Runs existing ActionBooks/ActionFlows up to this severity without asking each time; anything above is refused.
        Above the approval-free level the {what} needs approval once.
      </p>
    </div>
  );
}
