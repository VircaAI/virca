// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery } from "@tanstack/react-query";
import { useMemo } from "react";
import { api } from "../../api/client";
import type { MeResponse } from "../../api/types";
import { Label, Select } from "../../components/ui/Input";
import type { McpTokenRecord, RolesResponse } from "../users/ApproverDialog";

/**
 * What an AI run may do is its Run-as token's role and nothing else: its permissions, and its run
 * ceiling (run_max) for ActionBooks and ActionFlows, for AI schedules and incident AI actions alike.
 */
const LEVELS = ["normal", "minor", "warning", "major", "critical"];

/** A token that has not been revoked, is not past its end, and whose owner can still act. */
export function tokenLive(t: McpTokenRecord, now: number): boolean {
  return !t.revoked && (t.expires_ms === 0 || now < t.expires_ms);
}

/** What a role (or roles, comma separated) lets an AI do, in a few words. */
/** Permissions an unattended Run-as token should not hold: deciding, or setting up and administering. */
export const RISKY_RUN_AS = [
  "run.approve",
  "deploy.decide",
  "flow.review",
  "users.manage",
  "roles.manage",
  "tokens.manage",
  "approvers.manage",
  "settings.manage",
  "vpilot.manage",
  "pilot.manage",
];

export const RISKY_RUN_AS_TEXT =
  "Unattended steps act with this token's permissions; prefer a token whose role only runs (e.g. a custom role with run.execute, incident.view, incident.resolve).";

export function capabilities(
  role: string,
  roles: RolesResponse | undefined,
): { text: string; canRun: boolean; runMax: string; needsApproval: boolean; risky: string[] } {
  const perms = new Set<string>();
  if (!Array.isArray(roles?.roles)) return { text: role, canRun: true, runMax: "", needsApproval: false, risky: [] };
  let runMax = "";
  for (const r of role.split(",").map((x) => x.trim())) {
    const def = roles.roles.find((d) => d.name === r);
    for (const p of def?.permissions ?? []) perms.add(p);
    const m = def?.run_max ?? "";
    if (LEVELS.indexOf(m) > LEVELS.indexOf(runMax)) runMax = m;
  }
  const has = (...ps: string[]) => ps.some((p) => perms.has(p));
  const mark = (ok: boolean) => (ok ? "✓" : "✗");
  const canRun = has("run.execute") && runMax !== "";
  const admin = role.split(",").some((x) => x.trim() === "admin");
  return {
    // Approving runs and deploys is one mark; reviewing flows is its own (ai-operator reviews but does not approve).
    text: `${role} · ${canRun ? `level ${runMax}` : "runs ✗"} · authoring ${mark(has("book.write", "function.write"))} · approvals ${mark(
      has("run.approve", "deploy.decide"),
    )} · reviews ${mark(has("flow.review"))} · incident close ${mark(has("incident.resolve"))}`,
    canRun,
    runMax,
    // Nothing is approved: the Run-as level is the only authority (runs above it are refused).
    needsApproval: false,
    risky: admin ? ["the admin role"] : RISKY_RUN_AS.filter((p) => perms.has(p)),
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

export function RunAsField({ id, value, onChange, tokens, canManageTokens, noneLabel }: {
  id: string;
  value: string;
  onChange: (v: string) => void;
  tokens: McpTokenRecord[];
  canManageTokens: boolean;
  /** "schedule" or "rule's AI action", for the approval hint. */
  what: string;
  /** The first option, for no token: the select shows it while the value is empty, never the first token. */
  noneLabel?: string;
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
          <option value="">{noneLabel ?? "Choose a token"}</option>
          {value && !tokens.some((t) => t.name === value) ? <option value={value}>{value}</option> : null}
          {tokens.map((t) => (
            <option key={t.name} value={t.name}>
              {t.name} ({capabilities(t.role, roles).text})
            </option>
          ))}
        </Select>
      )}
      {caps && caps.risky.length > 0 && (
        <p className="mt-1 text-xs text-[var(--warn-ink)] m-0" role="note" data-testid="run-as-risky">
          {chosen?.name} holds {caps.risky.join(", ")}. {RISKY_RUN_AS_TEXT}
        </p>
      )}
      {caps && !caps.canRun && (
        <p className="mt-1 text-xs text-[var(--warn-ink)] m-0" role="note">
          This role cannot run ActionBooks/ActionFlows: the AI only inspects.
        </p>
      )}
      {caps && caps.canRun && (
        <p className="mt-1 text-xs text-[var(--text-muted)] m-0" role="status">
          Runs existing ActionBooks/ActionFlows up to {caps.runMax} (the role's level) without asking each time;
          anything above is refused, never sent for approval. You may choose only a Run as whose level you cover.
        </p>
      )}
      <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
        The AI acts with this token's role. As an agent acting for someone it never approves, reviews flows or decides
        deploys; prefer a role that only runs.
      </p>
    </div>
  );
}
