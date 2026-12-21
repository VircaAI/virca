// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Bell, Check, Copy, KeyRound, Lock, MessageSquare, Plus, Trash2, UserCheck } from "lucide-react";
import { useEffect, useMemo, useState, type FormEvent } from "react";
import { useChatLink } from "../../api/chat";
import { PageLayout } from "../../components/layout/PageLayout";
import { api } from "../../api/client";
import type { FeedResponse } from "../../api/types";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../components/ui/Card";
import { ConfirmDialog } from "../../components/ui/Dialog";
import { FieldError, Input, Label, Select } from "../../components/ui/Input";
import { useToast } from "../../components/ui/Toast";
import { ago, when } from "../../lib/format";
import { SubNav } from "../../components/layout/SubNav";
import { navigate } from "../../router/hashRouter";
import type { RoutePageProps } from "../../router/routes";
import { buildGettingStartedCommand } from "../help/HelpPage";
import {
  ExpiryBadge,
  splitRoles,
  TEMP_CHOICES,
  type McpTokenRecord,
} from "../users/ApproverDialog";

interface MyTokensResponse {
  tokens: McpTokenRecord[];
  roles: Array<{ name: string; description: string }>;
  prefix: string;
}

interface DelegateRecord {
  approver: string;
  delegate: string;
  start_ms: number;
  end_ms: number;
}

interface MyDelegateResponse {
  delegate: DelegateRecord | null;
  delegated_to_me: DelegateRecord[];
  i_approve: string[];
  my_approvers: string[];
}

interface SubRule {
  events: string[];
  min_level?: string;
  mine: boolean;
  via: string[];
}

interface NotifyKind {
  kind: string;
  level: string;
  description: string;
  perm: string;
  silence: boolean;
}

interface MyNotificationsResponse {
  principal: string;
  email: string;
  custom: boolean;
  rules: SubRule[];
  reachable: { slack_dm: boolean; email: boolean; mcp: boolean };
  kinds: NotifyKind[];
  can: { self: boolean; silence: boolean; manage: boolean; connect: boolean };
}

type AccountTab = "tokens" | "delegate" | "notifications" | "slack" | "password";

const VIA_LABELS: Record<string, string> = {
  any: "every way",
  mcp: "Web",
  email: "Mail",
  slack_dm: "Slack DM",
};

function toDateInput(ms: number): string {
  const d = new Date(ms - new Date().getTimezoneOffset() * 60_000);
  return d.toISOString().slice(0, 10);
}

const ACCOUNT_DENSITY: Record<AccountTab, "form" | "table"> = {
  delegate: "form", slack: "form", password: "form",
  tokens: "table", notifications: "table",
};

export function AccountPage({ me, route }: RoutePageProps) {
  const canOwnTokens = me.permissions.includes("tokens.own");
  const canNotifySelf = me.permissions.includes("notify.self");

  const chatLinkQ = useChatLink();

  const tabs = useMemo(() => {
    const list: Array<{ key: AccountTab; label: string; icon: typeof KeyRound }> = [];
    if (canOwnTokens) {
      list.push({ key: "tokens", label: "My AI tokens", icon: KeyRound });
    }
    list.push({ key: "delegate", label: "Delegate while away", icon: UserCheck });
    if (canNotifySelf) {
      list.push({ key: "notifications", label: "Notifications", icon: Bell });
    }
    // A failed check keeps the tab, so its error is shown instead of reading as "not configured".
    if (chatLinkQ.isLoading || chatLinkQ.isError || chatLinkQ.data?.configured || chatLinkQ.data?.slack_user) {
      list.push({ key: "slack", label: "Slack", icon: MessageSquare });
    }
    list.push({ key: "password", label: "Change password", icon: Lock });
    return list;
  }, [canOwnTokens, canNotifySelf, chatLinkQ.data, chatLinkQ.isError, chatLinkQ.isLoading]);

  const requested = route.segments[0] as AccountTab | undefined;
  const activeTab: AccountTab = tabs.some((t) => t.key === requested)
    ? (requested as AccountTab)
    : tabs[0].key;

  useEffect(() => {
    if (requested !== activeTab) {
      navigate(`account/${activeTab}`, true);
    }
  }, [requested, activeTab]);

  return (
    <PageLayout
      archetype="settings" density={ACCOUNT_DENSITY[activeTab]}
      subNav={
        <Card className="p-2">
          <SubNav label="Account sections" base="account" current={activeTab} groups={[{ group: me.username, items: tabs }]} />
        </Card>
      }
    >
      {activeTab === "tokens" && <MyTokensSection />}
      {activeTab === "delegate" && <DelegateSection />}
      {activeTab === "notifications" && <MyNotificationsSection />}
      {activeTab === "slack" && <SlackLinkSection chatLinkQ={chatLinkQ} />}
      {activeTab === "password" && <PasswordSection />}
    </PageLayout>
  );
}

function MyTokensSection() {
  const qc = useQueryClient();
  const toast = useToast();
  const [name, setName] = useState("");
  const [role, setRole] = useState("operator");
  const [expiresHours, setExpiresHours] = useState("0");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [created, setCreated] = useState<{ name: string; token: string } | null>(null);
  const [copied, setCopied] = useState(false);
  const [revokeTarget, setRevokeTarget] = useState<McpTokenRecord | null>(null);
  const [revokeBusy, setRevokeBusy] = useState(false);

  const tokensQ = useQuery({
    queryKey: ["account", "tokens"],
    queryFn: () => api.get<MyTokensResponse>("/api/me/tokens"),
  });

  useEffect(() => {
    const roles = tokensQ.data?.roles;
    if (roles && roles.length > 0 && !roles.some((r) => r.name === role)) {
      setRole(roles.some((r) => r.name === "operator") ? "operator" : roles[0].name);
    }
  }, [tokensQ.data, role]);

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      const res = await api.post<{ name: string; token: string }>("/api/me/tokens", {
        name: name.trim(),
        role,
        expires_hours: Number(expiresHours || 0),
      });
      setCreated(res);
      setCopied(false);
      setName("");
      toast.push(`Personal token ${res.name} created.`, "ok");
      void qc.invalidateQueries({ queryKey: ["account", "tokens"] });
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "Failed to create token");
    } finally {
      setBusy(false);
    }
  }

  async function handleRevoke() {
    if (!revokeTarget) return;
    setRevokeBusy(true);
    try {
      await api.post(`/api/me/tokens/${revokeTarget.id}/revoke`);
      toast.push(`Revoked ${revokeTarget.name}.`, "ok");
      setRevokeTarget(null);
      void qc.invalidateQueries({ queryKey: ["account", "tokens"] });
    } catch (e) {
      toast.push(e instanceof Error ? e.message : "Failed to revoke token", "error");
    } finally {
      setRevokeBusy(false);
    }
  }

  const live = (tokensQ.data?.tokens ?? []).filter((t) => !t.revoked);
  const cmd = created ? buildGettingStartedCommand(created.token) : "";

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>My AI tokens</CardTitle>
          <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
            Connect your own AI tool with a personal token. What it asks for comes to you first as
            its upper approver. Its roles must stay within yours.
          </p>
        </div>
      </CardHeader>
      <CardBody className="space-y-4">
        {tokensQ.isLoading ? (
          <Skeleton className="h-16 w-full" />
        ) : live.length === 0 ? (
          <EmptyState
            title="No personal tokens yet"
            description="Create one below to connect Claude Code or another MCP client under your account."
          />
        ) : (
          <div className="overflow-x-auto rounded-lg border border-[var(--border-default)]">
            <table className="virca-table">
              <thead>
                <tr>
                  <th>Token</th>
                  <th>Roles</th>
                  <th>Created</th>
                  <th>Last used</th>
                  <th>Status</th>
                  <th className="text-right">Action</th>
                </tr>
              </thead>
              <tbody>
                {live.map((t) => {
                  const expired = Boolean(t.expires_ms && t.expires_ms <= Date.now());
                  return (
                    <tr key={t.id}>
                      <td className="font-mono font-semibold">{t.name}</td>
                      <td>
                        <div className="flex flex-wrap gap-1">
                          {splitRoles(t.role).map((r) => (
                            <Badge key={r}>{r}</Badge>
                          ))}
                        </div>
                      </td>
                      <td className="text-xs text-[var(--text-muted)]">{ago(t.created_ms)}</td>
                      <td className="text-xs text-[var(--text-muted)]">{ago(t.last_used_ms)}</td>
                      <td>
                        <div className="flex flex-wrap gap-1">
                          {!expired && <Badge tone="ok">active</Badge>}
                          <ExpiryBadge expiresMs={t.expires_ms} />
                        </div>
                      </td>
                      <td className="text-right">
                        <Button size="sm" variant="danger" onClick={() => setRevokeTarget(t)}>
                          Revoke
                        </Button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        <form onSubmit={(e) => void handleCreate(e)} className="virca-field-row virca-form">
          <div>
            <Label htmlFor="my-token-name">Name</Label>
            <div className="flex items-center gap-1">
              <span className="font-mono text-xs text-[var(--text-muted)]">
                {tokensQ.data?.prefix ?? ""}
              </span>
              <Input
                id="my-token-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="op"
                required
                className="w-36"
              />
            </div>
          </div>
          <div>
            <Label htmlFor="my-token-role">Role</Label>
            <Select
              id="my-token-role"
              value={role}
              onChange={(e) => setRole(e.target.value)}
              className="w-40"
            >
              {(tokensQ.data?.roles ?? []).map((r) => (
                <option key={r.name} value={r.name}>
                  {r.name}
                </option>
              ))}
            </Select>
          </div>
          <div>
            <Label htmlFor="my-token-temp">Temporary</Label>
            <Select
              id="my-token-temp"
              value={expiresHours}
              onChange={(e) => setExpiresHours(e.target.value)}
              className="w-36"
            >
              {TEMP_CHOICES.map(([h, l]) => (
                <option key={h} value={String(h)}>
                  {l}
                </option>
              ))}
            </Select>
          </div>
          <Button type="submit" variant="primary" disabled={busy}>
            <Plus className="h-3.5 w-3.5" />
            {busy ? "Creating..." : "Create token"}
          </Button>
        </form>
        <FieldError message={err} />

        {created && (
          <div className="rounded-xl border border-[var(--ok)] bg-[var(--ok-soft)] p-4 space-y-2 text-xs">
            <p className="m-0 font-medium text-[var(--text-primary)]">
              Token <code className="font-mono">{created.name}</code> created; its upper approver is
              you. Copy this command now — the token is not shown again.
            </p>
            <ol className="list-decimal pl-5 space-y-2 m-0 text-[var(--text-secondary)]">
              <li>
                Make a folder for this token:
                <pre className="mt-1 rounded-lg bg-[var(--bg-surface)] border border-[var(--border-default)] px-3 py-2 font-mono text-xs overflow-x-auto">
                  {`mkdir -p ~/virca/${created.name} && cd ~/virca/${created.name}`}
                </pre>
              </li>
              <li>
                Connect Claude Code there:
                <div className="mt-1 flex items-start gap-2 rounded-lg bg-[var(--bg-surface)] border border-[var(--border-default)] px-3 py-2">
                  <code className="flex-1 font-mono text-xs break-all text-[var(--text-primary)]">
                    {cmd}
                  </code>
                  <Button
                    size="sm"
                    variant="primary"
                    onClick={() => {
                      if (navigator.clipboard?.writeText) {
                        void navigator.clipboard.writeText(cmd);
                      }
                      setCopied(true);
                    }}
                  >
                    {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    {copied ? "Copied" : "Copy"}
                  </Button>
                </div>
              </li>
            </ol>
          </div>
        )}
      </CardBody>

      <ConfirmDialog
        open={Boolean(revokeTarget)}
        onOpenChange={(v) => {
          if (!v && !revokeBusy) setRevokeTarget(null);
        }}
        title={revokeTarget ? `Revoke ${revokeTarget.name}?` : "Revoke token?"}
        description="The AI tool using it stops working at once. This cannot be undone."
        confirmLabel="Revoke"
        confirmVariant="danger"
        busy={revokeBusy}
        onConfirm={handleRevoke}
      />
    </Card>
  );
}

function DelegateSection() {
  const qc = useQueryClient();
  const toast = useToast();
  const [delegateUser, setDelegateUser] = useState("");
  const [startDate, setStartDate] = useState(() => toDateInput(Date.now()));
  const [endDate, setEndDate] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const delQ = useQuery({
    queryKey: ["account", "delegate"],
    queryFn: () => api.get<MyDelegateResponse>("/api/me/delegate"),
  });

  const candsQ = useQuery({
    queryKey: ["account", "approver-candidates"],
    queryFn: () => api.get<string[]>("/api/me/approver-candidates").catch(() => [] as string[]),
  });

  async function handleSet(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      const startMs = new Date(`${startDate}T00:00:00`).getTime();
      const endMs = new Date(`${endDate}T23:59:59`).getTime();
      await api.put("/api/me/delegate", {
        delegate: delegateUser.trim(),
        start_ms: startMs,
        end_ms: endMs,
      });
      toast.push("Delegate updated.", "ok");
      void qc.invalidateQueries({ queryKey: ["account", "delegate"] });
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "Failed to set delegate");
    } finally {
      setBusy(false);
    }
  }

  async function handleClear() {
    setBusy(true);
    setErr(null);
    try {
      await api.del("/api/me/delegate");
      toast.push("Delegate cleared.", "ok");
      void qc.invalidateQueries({ queryKey: ["account", "delegate"] });
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "Failed to clear delegate");
    } finally {
      setBusy(false);
    }
  }

  const data = delQ.data;
  const active = data?.delegate;

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Delegate while away</CardTitle>
          <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
            Requests that come to you also go to your delegate during the selected period.
          </p>
        </div>
      </CardHeader>
      <CardBody className="space-y-4">
        {active && (
          <div className="flex items-center justify-between gap-2 rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)] px-3 py-2 text-xs">
            <span>
              Active delegate: <strong>{active.delegate}</strong> · {toDateInput(active.start_ms)}{" "}
              – {toDateInput(active.end_ms)}
            </span>
            <Button size="sm" variant="secondary" onClick={() => void handleClear()} disabled={busy}>
              Clear
            </Button>
          </div>
        )}

        <form onSubmit={(e) => void handleSet(e)} className="space-y-3">
          <div>
            <Label htmlFor="delegate-user">Delegate (username)</Label>
            <Input
              id="delegate-user"
              list="delegate-candidates"
              value={delegateUser}
              onChange={(e) => setDelegateUser(e.target.value)}
              placeholder="username"
              required
            />
            <datalist id="delegate-candidates">
              {(candsQ.data ?? []).map((u) => (
                <option key={u} value={u} />
              ))}
            </datalist>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <Label htmlFor="delegate-start">From</Label>
              <Input
                id="delegate-start"
                type="date"
                value={startDate}
                onChange={(e) => setStartDate(e.target.value)}
                required
              />
            </div>
            <div>
              <Label htmlFor="delegate-end">To</Label>
              <Input
                id="delegate-end"
                type="date"
                value={endDate}
                onChange={(e) => setEndDate(e.target.value)}
                required
              />
            </div>
          </div>
          <FieldError message={err} />
          <Button type="submit" variant="primary" disabled={busy}>
            {busy ? "Saving..." : "Set delegate"}
          </Button>
        </form>

        {data && (
          <div className="space-y-1.5 border-t border-[var(--border-default)] pt-3 text-xs text-[var(--text-muted)]">
            {data.i_approve.length > 0 && (
              <p className="m-0">You approve for: {data.i_approve.join(", ")}</p>
            )}
            {data.delegated_to_me.length > 0 && (
              <p className="m-0">
                You are the delegate for:{" "}
                {data.delegated_to_me
                  .map((d) => `${d.approver} (${toDateInput(d.start_ms)} – ${toDateInput(d.end_ms)})`)
                  .join(", ")}
              </p>
            )}
            <p className="m-0">
              {data.my_approvers.length > 0
                ? `Your approvers: ${data.my_approvers.join(", ")}`
                : "You have no approvers; your requests go to the default approvers."}
            </p>
          </div>
        )}
      </CardBody>
    </Card>
  );
}

function MyNotificationsSection() {
  const qc = useQueryClient();
  const toast = useToast();
  const [email, setEmail] = useState("");
  const [rules, setRules] = useState<SubRule[]>([]);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const notifQ = useQuery({
    queryKey: ["account", "notifications"],
    queryFn: () => api.get<MyNotificationsResponse>("/api/me/notifications"),
  });

  const feedQ = useQuery({
    queryKey: ["account", "feed-recent"],
    queryFn: () =>
      api.get<FeedResponse>("/api/me/feed?latest=true&limit=10").catch(() => ({
        events: [],
        unread: 0,
        read_upto: 0,
        next_since: 0,
      })),
  });

  useEffect(() => {
    if (notifQ.data) {
      setEmail(notifQ.data.email || "");
      setRules(notifQ.data.rules.map((r) => ({ ...r, events: [...r.events], via: [...r.via] })));
    }
  }, [notifQ.data]);

  async function saveEmail() {
    setBusy(true);
    setErr(null);
    try {
      await api.put("/api/me/notifications", { email });
      toast.push("Notification email saved.", "ok");
      void qc.invalidateQueries({ queryKey: ["account", "notifications"] });
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Failed to save email");
    } finally {
      setBusy(false);
    }
  }

  async function saveRules() {
    setBusy(true);
    setErr(null);
    try {
      await api.put("/api/me/notifications", { rules });
      toast.push("Notification preferences saved.", "ok");
      void qc.invalidateQueries({ queryKey: ["account", "notifications"] });
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Failed to save notification rules");
    } finally {
      setBusy(false);
    }
  }

  async function resetRules() {
    setBusy(true);
    setErr(null);
    try {
      await api.put("/api/me/notifications", { reset: true });
      toast.push("Reset to default notification preferences.", "ok");
      void qc.invalidateQueries({ queryKey: ["account", "notifications"] });
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Failed to reset preferences");
    } finally {
      setBusy(false);
    }
  }

  function toggleVia(idx: number, channel: string) {
    setRules((prev) =>
      prev.map((r, i) => {
        if (i !== idx) return r;
        const nextVia = r.via.includes(channel)
          ? r.via.filter((v) => v !== channel)
          : [...r.via, channel];
        return { ...r, via: nextVia };
      }),
    );
  }

  const data = notifQ.data;
  const recent = feedQ.data?.events ?? [];

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Notifications</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              {data?.custom
                ? "Custom personal notification subscriptions."
                : "Default: everything that concerns you (your requests, decisions waiting for you), every way you can be reached."}
            </p>
          </div>
          {data && (
            <div className="flex flex-wrap gap-1">
              {Object.entries(data.reachable)
                .filter(([, ok]) => ok)
                .map(([k]) => (
                  <Badge key={k} tone="ok">
                    {VIA_LABELS[k] || k}
                  </Badge>
                ))}
            </div>
          )}
        </CardHeader>
        <CardBody className="space-y-4">
          <div className="virca-field-row">
            <div className="flex-1 min-w-[220px] max-w-xs">
              <Label htmlFor="acct-email">Mail address</Label>
              <Input
                id="acct-email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@example.com"
              />
            </div>
            <Button variant="secondary" onClick={() => void saveEmail()} disabled={busy}>
              Save email
            </Button>
          </div>

          <div className="space-y-2 border-t border-[var(--border-default)] pt-3">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold text-[var(--text-primary)] m-0">What I get</h3>
              <div className="flex gap-1.5">
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() =>
                    setRules((prev) => [
                      ...prev,
                      { events: ["run.failed"], mine: true, via: ["any"] },
                    ])
                  }
                >
                  <Plus className="h-3.5 w-3.5" />
                  Add
                </Button>
                {data?.custom && (
                  <Button size="sm" variant="secondary" onClick={() => void resetRules()} disabled={busy}>
                    Back to default
                  </Button>
                )}
              </div>
            </div>

            <div className="space-y-2">
              {rules.map((r, i) => (
                <div
                  key={i}
                  className="virca-field-row rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)]/60 p-2.5"
                >
                  <div className="w-48">
                    <Label>Events</Label>
                    <Input
                      value={r.events.join(", ")}
                      onChange={(e) => {
                        const vals = e.target.value
                          .split(",")
                          .map((x) => x.trim())
                          .filter(Boolean);
                        setRules((prev) =>
                          prev.map((item, idx) => (idx === i ? { ...item, events: vals } : item)),
                        );
                      }}
                    />
                  </div>
                  <div className="w-28">
                    <Label>Min level</Label>
                    <Select
                      value={r.min_level || ""}
                      onChange={(e) => {
                        const v = e.target.value || undefined;
                        setRules((prev) =>
                          prev.map((item, idx) => (idx === i ? { ...item, min_level: v } : item)),
                        );
                      }}
                    >
                      <option value="">any</option>
                      <option value="info">info</option>
                      <option value="warning">warning</option>
                      <option value="critical">critical</option>
                    </Select>
                  </div>
                  <label className="flex items-center gap-1.5 text-xs pb-1.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={r.mine !== false}
                      onChange={(e) =>
                        setRules((prev) =>
                          prev.map((item, idx) =>
                            idx === i ? { ...item, mine: e.target.checked } : item,
                          ),
                        )
                      }
                    />
                    only mine
                  </label>
                  <div className="flex flex-wrap items-center gap-2 pb-1.5 text-xs">
                    {(["any", "mcp", "email", "slack_dm"] as const).map((ch) => (
                      <label key={ch} className="flex items-center gap-1 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={r.via.includes(ch)}
                          onChange={() => toggleVia(i, ch)}
                        />
                        {VIA_LABELS[ch]}
                      </label>
                    ))}
                  </div>
                  <Button
                    variant="ghost"
                    onClick={() => setRules((prev) => prev.filter((_, idx) => idx !== i))}
                    aria-label="Remove subscription rule"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                </div>
              ))}
            </div>

            <div className="flex justify-end">
              <Button variant="primary" size="sm" onClick={() => void saveRules()} disabled={busy}>
                Save preferences
              </Button>
            </div>
            <FieldError message={err} />
          </div>
        </CardBody>
      </Card>

      {recent.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>Recent notifications</CardTitle>
          </CardHeader>
          <CardBody className="p-0">
            <table className="virca-table">
              <tbody>
                {recent.map((ev) => (
                  <tr key={ev.id}>
                    <td className="text-xs text-[var(--text-muted)] whitespace-nowrap">
                      {when(ev.ms)}
                    </td>
                    <td>
                      <code className="text-xs font-mono text-[var(--text-muted)] mr-2">{ev.kind}</code>
                      <span>{ev.title}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </CardBody>
        </Card>
      )}
    </div>
  );
}

function SlackLinkSection({
  chatLinkQ,
}: {
  chatLinkQ: ReturnType<typeof useChatLink>;
}) {
  const qc = useQueryClient();
  const toast = useToast();
  const [linkCommand, setLinkCommand] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const cl = chatLinkQ.data;

  async function handleGetCode() {
    setBusy(true);
    setErr(null);
    try {
      const res = await api.post<{ code: string; expires_ms: number; command: string }>(
        "/api/me/chat-link",
      );
      setLinkCommand(res.command);
      setCopied(false);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Failed to generate link code");
    } finally {
      setBusy(false);
    }
  }

  async function handleUnlink() {
    setBusy(true);
    setErr(null);
    try {
      await api.del("/api/me/chat-link");
      setLinkCommand(null);
      toast.push("Slack account unlinked.", "ok");
      void qc.invalidateQueries({ queryKey: ["account", "chat-link"] });
      void qc.invalidateQueries({ queryKey: ["slack", "links"] });
      void qc.invalidateQueries({ queryKey: ["settings", "chat"] });
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Failed to unlink Slack account");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Slack</CardTitle>
          <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
            Run <code>/virca login</code> in Slack or get a link code below. Use App Home and
            message buttons to approve, reject, deploy and apply with your own VIRCA roles.
          </p>
        </div>
      </CardHeader>
      <CardBody className="space-y-3">
        {chatLinkQ.isError && (
          <div className="space-y-2">
            <FieldError message={`Could not check the Slack connection: ${chatLinkQ.error.message}`} />
            <Button variant="secondary" onClick={() => void chatLinkQ.refetch()} disabled={chatLinkQ.isFetching}>
              Retry
            </Button>
          </div>
        )}
        {!cl ? (
          !chatLinkQ.isError && <Skeleton className="h-10 w-full" />
        ) : cl.slack_user ? (
          <div className="space-y-3">
            <div className="flex items-center gap-2 text-xs">
              <Badge tone="ok">linked</Badge>
              <code className="font-mono text-[var(--text-primary)]">{cl.slack_user}</code>
              <span className="text-[var(--text-muted)]">{ago(cl.linked_ms)}</span>
            </div>
            <Button variant="secondary" onClick={() => void handleUnlink()} disabled={busy}>
              Unlink
            </Button>
          </div>
        ) : cl.configured ? (
          <div className="space-y-3">
            <Button variant="primary" onClick={() => void handleGetCode()} disabled={busy}>
              {busy ? "Generating..." : "Get a link code"}
            </Button>
            {linkCommand && (
              <div className="space-y-1.5 text-xs">
                <p className="m-0 text-[var(--text-secondary)]">
                  In Slack, run this command within 10 minutes:
                </p>
                <div className="flex items-center gap-2 rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)] px-3 py-2">
                  <code className="flex-1 font-mono text-xs">{linkCommand}</code>
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => {
                      if (navigator.clipboard?.writeText) {
                        void navigator.clipboard.writeText(linkCommand);
                      }
                      setCopied(true);
                    }}
                  >
                    {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    {copied ? "Copied" : "Copy"}
                  </Button>
                </div>
              </div>
            )}
          </div>
        ) : (
          <p className="text-xs text-[var(--text-muted)] m-0">
            Slack is not configured yet. An administrator can connect a Slack app under Settings →
            Chat (Slack).
          </p>
        )}
        <FieldError message={err} />
      </CardBody>
    </Card>
  );
}

function PasswordSection() {
  const toast = useToast();
  const [current, setCurrent] = useState("");
  const [nextPw, setNextPw] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      await api.put("/api/me/password", { current, new: nextPw });
      setCurrent("");
      setNextPw("");
      toast.push("Password updated.", "ok");
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "Failed to change password");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>Change password</CardTitle>
      </CardHeader>
      <CardBody>
        <form onSubmit={(e) => void handleSubmit(e)} className="space-y-3">
          <div>
            <Label htmlFor="acct-cur-pw">Current password</Label>
            <Input
              id="acct-cur-pw"
              type="password"
              autoComplete="current-password"
              value={current}
              onChange={(e) => setCurrent(e.target.value)}
              required
            />
          </div>
          <div>
            <Label htmlFor="acct-new-pw">New password</Label>
            <Input
              id="acct-new-pw"
              type="password"
              autoComplete="new-password"
              value={nextPw}
              onChange={(e) => setNextPw(e.target.value)}
              required
            />
          </div>
          <FieldError message={err} />
          <Button type="submit" variant="primary" disabled={busy}>
            {busy ? "Updating..." : "Change password"}
          </Button>
        </form>
      </CardBody>
    </Card>
  );
}
