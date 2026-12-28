// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../../api/client";
import type { UserRecord } from "../../api/types";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Dialog } from "../../components/ui/Dialog";
import { FieldError, Label, Select } from "../../components/ui/Input";
import { useToast } from "../../components/ui/Toast";
import { when } from "../../lib/format";

export type { UserRecord } from "../../api/types";

export interface McpTokenRecord {
  id: number;
  name: string;
  role: string;
  created_by: string;
  created_ms: number;
  last_used_ms: number;
  revoked: boolean;
  expires_ms: number;
  owner: string;
  /** Information only: its creator is disabled or expired. The token keeps working. */
  owner_inactive?: boolean;
  /** When it was revoked (0 = active). */
  revoked_ms?: number;
  /** A revoked token: what still refers to it (blocks deleting it). */
  refs?: string[];
}

export interface RoleDef {
  name: string;
  description: string;
  permissions: string[];
  /** The role's level: holders' own runs at or below it start without approval and, with run.approve,
   * they decide requests at or below it; "" = none. */
  run_max?: string;
  /** Levels for some action groups, overriding run_max there. */
  group_limits?: GroupLevel[];
  builtin: boolean;
  holders: string[];
  /** Turned off: grants nothing to its holders until turned on again. */
  enabled?: boolean;
  /** Off right now (the same as !enabled). */
  off?: boolean;
}

export interface GroupLevel {
  action_group: string;
  level: string;
}

export interface PermissionDef {
  key: string;
  area: string;
  description: string;
  ceiling: boolean;
  web_only: boolean;
}

export interface RolesResponse {
  roles: RoleDef[];
  permissions: PermissionDef[];
}

export interface ApproverPrincipal {
  principal: string;
  kind: "user" | "token";
  roles: string[];
  status: "ok" | "unset" | "inactive";
  approvers: string[];
  upper: string | null;
  chain: string[];
}

export interface ApproversOverview {
  principals: ApproverPrincipal[];
  gaps: number;
  default_approvers: string[];
}

export const SEVS = ["normal", "minor", "warning", "major", "critical"] as const;

export const TEMP_CHOICES: ReadonlyArray<readonly [number, string]> = [
  [0, "No end"],
  [8, "8 hours"],
  [24, "1 day"],
  [168, "7 days"],
  [720, "30 days"],
  [2160, "90 days"],
];

export function splitRoles(s?: string | null): string[] {
  return String(s || "")
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean);
}

/** A turned-off role grants nothing. */
function roleOn(r: RoleDef): boolean {
  return r.enabled !== false && !r.off;
}

/** Has a level somewhere: its default or one for any action group. */
export function hasAnyLevel(r: RoleDef): boolean {
  return Boolean(r.run_max) || (r.group_limits ?? []).some((g) => Boolean(g.level));
}

/** One role on its own makes its holders approvers: on, run.approve and a level somewhere. */
export function roleCanDecide(r: RoleDef): boolean {
  return roleOn(r) && r.permissions.includes("run.approve") && hasAnyLevel(r);
}

/** As the server judges a holder: across the roles it holds that are on, run.approve from any of
 * them and a level (default or any group) from any of them. */
export function roleDecides(roleStr: string, roles: readonly RoleDef[]): boolean {
  const held = splitRoles(roleStr)
    .map((name) => roles.find((x) => x.name === name))
    .filter((r): r is RoleDef => r !== undefined && roleOn(r));
  return held.some((r) => r.permissions.includes("run.approve")) && held.some(hasAnyLevel);
}

export function formatTimeLeft(ms: number): string {
  const m = Math.round((ms - Date.now()) / 60_000);
  if (m < 60) return `${Math.max(m, 0)}m`;
  if (m < 2880) return `${Math.round(m / 60)}h`;
  return `${Math.round(m / 1440)}d`;
}

export function ExpiryBadge({ expiresMs }: { expiresMs?: number | null }) {
  if (!expiresMs) return null;
  if (expiresMs <= Date.now()) {
    return <Badge tone="danger">expired</Badge>;
  }
  return (
    <span title={when(expiresMs)}>
      <Badge tone="warn">temporary · {formatTimeLeft(expiresMs)} left</Badge>
    </span>
  );
}

export function ApproverCell({ principal }: { principal?: ApproverPrincipal }) {
  if (!principal) {
    return <span className="text-xs text-[var(--text-muted)]">—</span>;
  }
  const isAdmin = (principal.roles || []).includes("admin");
  const showGap = principal.status !== "ok" && !isAdmin;
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {principal.upper ? (
        <span className="font-mono text-xs text-[var(--text-primary)]">{principal.upper}</span>
      ) : (
        <span className="text-xs text-[var(--text-muted)]">default</span>
      )}
      {showGap && (
        <Badge tone="warn">{principal.status === "unset" ? "none set" : "none available"}</Badge>
      )}
    </div>
  );
}

export interface ApproverChoice {
  name: string;
  roles: string;
}

export function computeApproverChoices(
  users: readonly UserRecord[],
  tokens: readonly McpTokenRecord[],
  roles: readonly RoleDef[],
  includeRoles: boolean,
): ApproverChoice[] {
  const now = Date.now();
  const people = users
    .filter((u) => !u.disabled && (!u.expires_ms || u.expires_ms > now) && roleDecides(u.role, roles))
    .map((u) => ({ name: u.username, roles: u.role }));
  const toks = tokens
    .filter((t) => !t.revoked && (!t.expires_ms || t.expires_ms > now) && roleDecides(t.role, roles))
    .map((t) => ({ name: `mcp:${t.name}`, roles: t.role }));
  if (!includeRoles) {
    return [...people, ...toks];
  }
  const byRole = roles
    .filter(roleCanDecide)
    .map((r) => ({ name: `role:${r.name}`, roles: `everyone with ${r.name} (up to ${r.run_max || "none"} by default)` }));
  return [...byRole, ...people, ...toks];
}

/** `GET /api/approvers/for/:principal`: the stored assignment, also for expired principals. */
export interface StoredApprovers {
  principal: string;
  approvers: string[];
  upper: string | null;
}

export interface ApproverDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  principal: string | null;
  currentUpper?: string | null;
  onSaved?: () => void;
}

export function ApproverDialog({
  open,
  onOpenChange,
  principal,
  currentUpper,
  onSaved,
}: ApproverDialogProps) {
  const toast = useToast();
  const queryClient = useQueryClient();
  // null until the person picks something: until then the stored upper approver is shown and saved.
  const [edited, setEdited] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const usersQ = useQuery({
    queryKey: ["governance", "users"],
    queryFn: () => api.get<UserRecord[]>("/api/users").catch(() => [] as UserRecord[]),
    enabled: open,
  });

  const tokensQ = useQuery({
    queryKey: ["governance", "mcp-tokens"],
    queryFn: () =>
      api.get<{ tokens: McpTokenRecord[] }>("/api/mcp-tokens").catch(() => ({ tokens: [] as McpTokenRecord[] })),
    enabled: open,
  });

  const rolesQ = useQuery({
    queryKey: ["governance", "roles"],
    queryFn: () =>
      api.get<RolesResponse>("/api/roles").catch(() => ({ roles: [] as RoleDef[], permissions: [] })),
    enabled: open,
  });

  // The overview lists live principals only; an expired user or token, or a token whose owner is
  // inactive, can still have a stored upper approver. Read it before Save can write over it.
  const currentQ = useQuery({
    queryKey: ["governance", "approver-for", principal],
    queryFn: () => api.get<StoredApprovers>(`/api/approvers/for/${encodeURIComponent(principal ?? "")}`),
    enabled: open && Boolean(principal),
  });

  // Each change of open or principal starts a new session. A save that answers after its session
  // ended still reports success, but never closes the dialog or sets its busy, error or stored value.
  const session = useRef(0);
  useEffect(() => {
    session.current += 1;
    if (open) {
      setEdited(null);
      setErr(null);
      setBusy(false);
    }
  }, [open, principal]);

  const selected = edited ?? (currentQ.isSuccess ? currentQ.data.upper ?? "" : currentUpper ?? "");
  const loadErr = currentQ.isError
    ? `Could not load the current upper approver: ${
        currentQ.error instanceof Error ? currentQ.error.message : "unknown error"
      }`
    : null;

  const candidates = useMemo(() => {
    const list = computeApproverChoices(
      usersQ.data ?? [],
      tokensQ.data?.tokens ?? [],
      rolesQ.data?.roles ?? [],
      false,
    );
    return list.filter((c) => c.name !== principal);
  }, [usersQ.data, tokensQ.data, rolesQ.data, principal]);

  async function handleSave() {
    if (!principal || busy) return;
    const target = principal;
    const saveSession = session.current;
    const inSession = () => session.current === saveSession;
    const approvers = selected ? [selected] : [];
    setBusy(true);
    setErr(null);
    try {
      const res = await api.post<{ approvers?: string[] } | undefined>(
        `/api/approvers/for/${encodeURIComponent(target)}`,
        { approvers },
      );
      const key = ["governance", "approver-for", target];
      if (inSession()) {
        // Cancel any in-flight read predating this save so it cannot overwrite the stored value.
        void queryClient.cancelQueries({ queryKey: key, exact: true });
        // Show what the server stored on the next open without waiting here for a refetch.
        const stored = Array.isArray(res?.approvers) ? res.approvers : approvers;
        const upper = stored[0] ?? null;
        queryClient.setQueryData<StoredApprovers>(key, { principal: target, approvers: stored, upper });
        void queryClient.invalidateQueries({ queryKey: key, refetchType: "none" });
        onOpenChange(false);
      } else {
        // A later session may have saved since: read the server again instead of caching this answer.
        void queryClient.invalidateQueries({ queryKey: key });
      }
      toast.push(`Upper approver updated for ${target}.`, "ok");
      onSaved?.();
    } catch (e) {
      if (inSession()) setErr(e instanceof Error ? e.message : "Failed to update upper approver");
    } finally {
      if (inSession()) setBusy(false);
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title={principal ? `Upper approver for ${principal}` : "Upper approver"}
      description="One person or token. Following each upper approver gives the approver chain; a request goes to the first one whose level covers it. None sends requests to the default approvers."
      footer={
        <>
          <Button variant="secondary" onClick={() => onOpenChange(false)} disabled={busy}>
            Cancel
          </Button>
          <Button
            variant="primary"
            onClick={() => void handleSave()}
            disabled={busy || !principal || currentQ.isPending || currentQ.isFetching || currentQ.isError}
          >
            {busy ? "Saving..." : "Save"}
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <div>
          <Label htmlFor="upper-approver-select">Upper approver</Label>
          <Select
            id="upper-approver-select"
            value={selected}
            onChange={(e) => setEdited(e.target.value)}
            disabled={busy}
          >
            <option value="">None (default approvers)</option>
            {selected && !candidates.some((c) => c.name === selected) && (
              <option value={selected}>{selected} (inactive)</option>
            )}
            {candidates.map((c) => (
              <option key={c.name} value={c.name}>
                {c.name} · {c.roles}
              </option>
            ))}
          </Select>
        </div>
        <FieldError message={err ?? loadErr} />
      </div>
    </Dialog>
  );
}
