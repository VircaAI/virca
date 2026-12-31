// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Bell, History, Plus, RefreshCw, RotateCcw, Send, Trash2 } from "lucide-react";
import { useEffect, useState } from "react";
import { api } from "../../../api/client";
import type { MeResponse } from "../../../api/types";
import { Badge, type BadgeTone } from "../../../components/ui/Badge";
import { Button } from "../../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, Skeleton } from "../../../components/ui/Card";
import { ConfirmDialog } from "../../../components/ui/Dialog";
import { FieldError, Input, Label, Select } from "../../../components/ui/Input";
import { TabContent, Tabs } from "../../../components/ui/Tabs";
import { useToast } from "../../../components/ui/Toast";
import { ago, when } from "../../../lib/format";
import { navigate } from "../../../router/hashRouter";

interface NotifyFilter {
  groups?: string[];
  tags?: string[];
  books?: string[];
  labels?: string[];
  requesters?: string[];
  origins?: string[];
  rules?: string[];
  sources?: string[];
  alert_labels?: string[];
}

interface NotifyDest {
  kind: string;
  target: string;
}

interface NotifyRule {
  id?: string;
  name: string;
  enabled?: boolean;
  events: string[];
  min_level?: string;
  include?: NotifyFilter;
  exclude?: NotifyFilter;
  include_trial?: boolean;
  to: NotifyDest[];
  digest?: string;
  digest_hour?: number;
  author?: string;
}

interface NotifyKind {
  kind: string;
  level: string;
  perm: string;
  silence: boolean;
  description: string;
}

interface NotifyViewResponse {
  principals: string[];
  rules: NotifyRule[];
  smtp: {
    host: string;
    port: number;
    tls: string;
    user: string;
    from: string;
    password_set: boolean;
    ready: boolean;
  };
  webhooks: Array<{ name: string; url: string; signed: boolean }>;
  slack_ready: boolean;
  kinds: NotifyKind[];
  levels: string[];
  destinations: string[];
  origins: string[];
}

interface NotifyPreviewResponse {
  days: number;
  messages_per_destination: number;
  events: number;
  repeats_folded: number;
  silenced: number;
  trial_skipped: number;
  by_kind: Record<string, number>;
  samples: string[];
  destinations: number;
  hint: string;
}

interface SilenceEntry {
  id: number;
  scope: {
    events?: string[];
    filter?: NotifyFilter;
  };
  reason: string;
  created_by: string;
  created_ms: number;
  until_ms: number;
  ended_ms: number;
  active: boolean;
  muted: number;
}

interface DeliveryEntry {
  rule: string;
  kind: string;
  target: string;
  status: string;
  error: string;
  tries: number;
}

interface DeliveryLogEvent {
  id: number;
  ms: number;
  kind: string;
  level: string;
  title: string;
  count: number;
  silenced: number;
  deliveries: DeliveryEntry[];
}

interface HistoryEntry {
  id: number;
  key: string;
  value: unknown[];
  by: string;
  ms: number;
  note: string;
}

interface EditableWebhook {
  name: string;
  url: string;
  shown: string;
  signed: boolean;
  secret: string;
}

const DEST_KINDS: Array<[string, string]> = [
  ["slack", "Slack channel"],
  ["slack_dm", "Slack DM"],
  ["email", "Mail"],
  ["webhook", "Webhook"],
  ["mcp", "Web / MCP feed"],
];

const TARGET_HINTS: Record<string, string> = {
  slack: "C0123ABCD",
  slack_dm: "username",
  email: "user or ops@example.com",
  webhook: "webhook name",
  mcp: "user or mcp:token",
};

const FILTER_FIELDS: Array<[keyof NotifyFilter, string, string]> = [
  ["groups", "Groups", "Action groups, e.g. prod"],
  ["tags", "Host tags", "Host tags, e.g. env=prod"],
  ["books", "Books", "ActionBook / ActionFlow names; * allowed"],
  ["labels", "Book labels", "Book @labels, e.g. db, web"],
  ["requesters", "Requesters", "user, mcp:<token>, schedule:<name>; * allowed"],
  ["origins", "Origins", "manual, schedule, flow, or mcp"],
  ["rules", "Response rules", "Incidents: names of the response rules that ran; * allowed"],
  ["sources", "Alert sources", "Incidents: alert sources (event source names), e.g. prod_monitoring"],
  ["alert_labels", "Alert labels", "Incidents: alert labels as key=value; * allowed, e.g. env=prod*"],
];

const DIGEST_OPTIONS: Array<[string, string]> = [
  ["", "Each item"],
  ["minute", "1-minute bundle"],
  ["10min", "10-minute bundle"],
  ["hour", "Hourly summary"],
  ["day", "Daily summary"],
];

const SILENCE_DURATIONS: Array<[number, string]> = [
  [0.5, "30 minutes"],
  [1, "1 hour"],
  [2, "2 hours"],
  [4, "4 hours"],
  [8, "8 hours"],
  [24, "1 day"],
  [72, "3 days"],
  [168, "7 days"],
];

const SMTP_DEFAULT_PORTS: Record<string, number> = {
  starttls: 587,
  tls: 465,
  none: 25,
};

function parseCsv(value: string): string[] {
  return value
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function formatCsv(values?: string[]): string {
  return (values || []).join(", ");
}

function kindMatchesPattern(pattern: string, kind: string): boolean {
  return (
    pattern === "*" ||
    pattern === kind ||
    (pattern.endsWith(".*") && kind.split(".")[0] === pattern.slice(0, -2))
  );
}

function levelTone(level: string): BadgeTone {
  if (level === "critical") return "danger";
  if (level === "warning") return "warn";
  return "neutral";
}

function formatRemaining(untilMs: number): string {
  const mins = Math.max(0, Math.round((untilMs - Date.now()) / 60_000));
  if (mins >= 1440) return `${Math.floor(mins / 1440)}d ${Math.floor((mins % 1440) / 60)}h`;
  if (mins >= 60) return `${Math.floor(mins / 60)}h ${mins % 60}m`;
  return `${mins}m`;
}

function lsGet(key: string): string {
  try {
    return window.localStorage.getItem(key) ?? "";
  } catch {
    return "";
  }
}

function lsSet(key: string, val: string): void {
  try {
    window.localStorage.setItem(key, val);
  } catch {
    // ignore storage errors
  }
}

export function NotificationsSettingsPage({ me }: { me: MeResponse }) {
  const qc = useQueryClient();
  const toast = useToast();

  const canRules = me.permissions.includes("notify.manage");
  const canConn = me.permissions.includes("notify.connect");
  const canSilence = me.permissions.includes("notify.silence");
  const canSelf = me.permissions.includes("notify.self");
  const canViewNotify = canRules || canConn;

  const [tab, setTab] = useState<string>(() => (canViewNotify ? "connections" : "silences"));

  // SMTP form state
  const [smtpHost, setSmtpHost] = useState("");
  const [smtpPort, setSmtpPort] = useState("");
  const [smtpTls, setSmtpTls] = useState("starttls");
  const [smtpUser, setSmtpUser] = useState("");
  const [smtpFrom, setSmtpFrom] = useState("");
  const [smtpPassword, setSmtpPassword] = useState("");
  const [showSmtpPassword, setShowSmtpPassword] = useState(false);
  const [smtpBusy, setSmtpBusy] = useState(false);
  const [smtpErr, setSmtpErr] = useState<string | null>(null);
  const [mailTestTo, setMailTestTo] = useState(() => lsGet("virca.mailTestTo"));
  const [mailTestBusy, setMailTestBusy] = useState(false);

  // Webhooks form state
  const [hooks, setHooks] = useState<EditableWebhook[]>([]);
  const [hooksBusy, setHooksBusy] = useState(false);
  const [hooksErr, setHooksErr] = useState<string | null>(null);
  const [hookTestBusy, setHookTestBusy] = useState<string | null>(null);

  // Rules editor state
  const [rules, setRules] = useState<NotifyRule[]>([]);
  const [rulesBusy, setRulesBusy] = useState(false);
  const [rulesErr, setRulesErr] = useState<string | null>(null);
  const [previews, setPreviews] = useState<Record<number, { data?: NotifyPreviewResponse; error?: string; loading?: boolean }>>({});
  const [revertTarget, setRevertTarget] = useState<HistoryEntry | null>(null);
  const [revertBusy, setRevertBusy] = useState(false);

  // Silence creation form state
  const [silenceCats, setSilenceCats] = useState<string[]>([]);
  const [silenceGroups, setSilenceGroups] = useState("");
  const [silenceTags, setSilenceTags] = useState("");
  const [silenceBooks, setSilenceBooks] = useState("");
  const [silenceRequesters, setSilenceRequesters] = useState("");
  const [silenceHours, setSilenceHours] = useState<number>(2);
  const [silenceReason, setSilenceReason] = useState("");
  const [silenceBusy, setSilenceBusy] = useState(false);
  const [silenceErr, setSilenceErr] = useState<string | null>(null);
  const [endingSilenceId, setEndingSilenceId] = useState<number | null>(null);

  const notifyQ = useQuery({
    queryKey: ["settings", "notify"],
    enabled: canViewNotify,
    queryFn: () => api.get<NotifyViewResponse>("/api/notify"),
  });

  const silencesQ = useQuery({
    queryKey: ["settings", "notify", "silences"],
    queryFn: () => api.get<{ silences: SilenceEntry[] }>("/api/notify/silences"),
  });

  const historyQ = useQuery({
    queryKey: ["settings", "notify", "history"],
    enabled: canRules,
    queryFn: () =>
      api
        .get<{ history: HistoryEntry[] }>("/api/config-history?key=notify.rules")
        .catch(() => ({ history: [] as HistoryEntry[] })),
  });

  const logQ = useQuery({
    queryKey: ["settings", "notify", "log"],
    enabled: canViewNotify,
    queryFn: () =>
      api
        .get<{ events: DeliveryLogEvent[] }>("/api/notify/log")
        .catch(() => ({ events: [] as DeliveryLogEvent[] })),
  });

  useEffect(() => {
    const v = notifyQ.data;
    if (!v) return;
    setSmtpHost(v.smtp.host || "");
    setSmtpPort(v.smtp.port ? String(v.smtp.port) : "");
    setSmtpTls(v.smtp.tls || "starttls");
    setSmtpUser(v.smtp.user || "");
    setSmtpFrom(v.smtp.from || "");
    setSmtpPassword("");
    setHooks(
      (v.webhooks || []).map((h) => ({
        name: h.name,
        url: "",
        shown: h.url,
        signed: h.signed,
        secret: "",
      })),
    );
    setRules(JSON.parse(JSON.stringify(v.rules || [])) as NotifyRule[]);
    setPreviews({});
  }, [notifyQ.data]);

  function refreshAll() {
    void qc.invalidateQueries({ queryKey: ["settings", "notify"] });
  }

  async function saveSmtp() {
    setSmtpBusy(true);
    setSmtpErr(null);
    try {
      await api.put("/api/notify/connection", {
        smtp: {
          host: smtpHost.trim(),
          port: Number(smtpPort) || 0,
          tls: smtpTls,
          user: smtpUser.trim(),
          from: smtpFrom.trim(),
          password: smtpPassword || null,
        },
      });
      setSmtpPassword("");
      toast.push("Mail (SMTP) settings saved.", "ok");
      refreshAll();
    } catch (e) {
      setSmtpErr(e instanceof Error ? e.message : "Failed to save SMTP settings");
    } finally {
      setSmtpBusy(false);
    }
  }

  async function sendTestMail() {
    setMailTestBusy(true);
    setSmtpErr(null);
    lsSet("virca.mailTestTo", mailTestTo);
    try {
      await api.post("/api/notify/test", { via: "email", target: mailTestTo.trim() });
      toast.push("Test email sent.", "ok");
    } catch (e) {
      setSmtpErr(e instanceof Error ? e.message : "Failed to send test email");
    } finally {
      setMailTestBusy(false);
    }
  }

  async function saveWebhooks() {
    setHooksBusy(true);
    setHooksErr(null);
    try {
      await api.put("/api/notify/connection", {
        webhooks: hooks.map((h) => ({
          name: h.name.trim(),
          url: h.url.trim() || null,
          secret: h.secret ? h.secret : null,
        })),
      });
      toast.push("Webhooks saved.", "ok");
      refreshAll();
    } catch (e) {
      setHooksErr(e instanceof Error ? e.message : "Failed to save webhooks");
    } finally {
      setHooksBusy(false);
    }
  }

  async function sendTestWebhook(name: string) {
    setHookTestBusy(name);
    setHooksErr(null);
    try {
      await api.post("/api/notify/test", { via: "webhook", target: name });
      toast.push(`Test webhook sent to ${name}.`, "ok");
    } catch (e) {
      setHooksErr(e instanceof Error ? e.message : "Failed to send test webhook");
    } finally {
      setHookTestBusy(null);
    }
  }

  async function saveRules() {
    setRulesBusy(true);
    setRulesErr(null);
    try {
      await api.put("/api/notify/rules", { rules });
      toast.push("Notification rules saved.", "ok");
      refreshAll();
    } catch (e) {
      setRulesErr(e instanceof Error ? e.message : "Failed to save notification rules");
    } finally {
      setRulesBusy(false);
    }
  }

  async function previewRule(index: number) {
    setPreviews((prev) => ({ ...prev, [index]: { loading: true } }));
    try {
      const data = await api.post<NotifyPreviewResponse>("/api/notify/preview", {
        rule: rules[index],
      });
      setPreviews((prev) => ({ ...prev, [index]: { data } }));
    } catch (e) {
      setPreviews((prev) => ({
        ...prev,
        [index]: { error: e instanceof Error ? e.message : "Preview failed" },
      }));
    }
  }

  async function handleConfirmRevert() {
    if (!revertTarget) return;
    setRevertBusy(true);
    try {
      await api.post(`/api/config-history/${revertTarget.id}/revert`);
      toast.push(`Reverted notification rules to snapshot #${revertTarget.id}.`, "ok");
      setRevertTarget(null);
      refreshAll();
    } catch (e) {
      toast.push(e instanceof Error ? e.message : "Failed to revert rules", "error");
    } finally {
      setRevertBusy(false);
    }
  }

  async function createSilence() {
    setSilenceBusy(true);
    setSilenceErr(null);
    try {
      const events = silenceCats.map((c) => `${c}.*`);
      await api.post("/api/notify/silences", {
        events,
        filter: {
          groups: parseCsv(silenceGroups),
          tags: parseCsv(silenceTags),
          books: parseCsv(silenceBooks),
          requesters: parseCsv(silenceRequesters),
        },
        hours: Number(silenceHours),
        reason: silenceReason.trim(),
      });
      setSilenceCats([]);
      setSilenceGroups("");
      setSilenceTags("");
      setSilenceBooks("");
      setSilenceRequesters("");
      setSilenceReason("");
      toast.push("Silence created.", "ok");
      void qc.invalidateQueries({ queryKey: ["settings", "notify", "silences"] });
    } catch (e) {
      setSilenceErr(e instanceof Error ? e.message : "Failed to create silence");
    } finally {
      setSilenceBusy(false);
    }
  }

  async function endSilence(id: number) {
    setEndingSilenceId(id);
    setSilenceErr(null);
    try {
      await api.del(`/api/notify/silences/${id}`);
      toast.push(`Silence #${id} ended.`, "ok");
      void qc.invalidateQueries({ queryKey: ["settings", "notify", "silences"] });
    } catch (e) {
      setSilenceErr(e instanceof Error ? e.message : "Failed to end silence");
    } finally {
      setEndingSilenceId(null);
    }
  }

  function updateRule(index: number, updater: (r: NotifyRule) => NotifyRule) {
    setRules((prev) => prev.map((r, i) => (i === index ? updater(r) : r)));
  }

  if ((canViewNotify && notifyQ.isLoading) || silencesQ.isLoading) {
    return (
      <Card>
        <CardBody className="space-y-3">
          <Skeleton className="h-8 w-48" />
          <Skeleton className="h-32 w-full" />
        </CardBody>
      </Card>
    );
  }

  if (canViewNotify && notifyQ.isError) {
    return (
      <Card>
        <CardBody>
          <FieldError
            message={
              notifyQ.error instanceof Error
                ? notifyQ.error.message
                : "Failed to load notification settings."
            }
          />
        </CardBody>
      </Card>
    );
  }

  const v = notifyQ.data;
  const kinds = v?.kinds ?? [];
  const categories = [...new Set(kinds.map((k) => k.kind.split(".")[0]))];
  const silenceableCategories = [
    ...new Set(kinds.filter((k) => k.silence).map((k) => k.kind.split(".")[0])),
  ].filter((c) => c !== "notify");
  const silences = silencesQ.data?.silences ?? [];
  const activeSilences = silences.filter((s) => s.active);
  const endedSilences = silences.filter((s) => !s.active);
  const logEvents = logQ.data?.events ?? [];
  const history = historyQ.data?.history ?? [];

  const targetSuggestions = (kind: string): string[] => {
    if (kind === "webhook") return (v?.webhooks ?? []).map((h) => h.name);
    if (kind === "slack") return [];
    return v?.principals ?? [];
  };

  const tabItems = [
    ...(canViewNotify ? [{ value: "connections", label: "Connections" }] : []),
    ...(canViewNotify ? [{ value: "rules", label: "Rules", badge: rules.length }] : []),
    { value: "silences", label: "Silences", badge: activeSilences.length },
    ...(canViewNotify ? [{ value: "log", label: "Delivery Log", badge: logEvents.length }] : []),
  ];

  const activeTab = tabItems.some((t) => t.value === tab) ? tab : (tabItems[0]?.value ?? "silences");

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <div className="flex items-start gap-2.5">
            <Bell className="mt-0.5 h-4 w-4 text-[var(--accent)] shrink-0" />
            <div>
              <CardTitle>Notifications</CardTitle>
              <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
                Shared rules route VIRCA events to Slack, mail, webhooks, or MCP feeds. Approval
                requests and security alerts cannot be muted.
              </p>
            </div>
          </div>
          {v && (
            <div className="flex flex-wrap items-center gap-1.5">
              <Badge tone={v.smtp.ready ? "ok" : "neutral"}>
                {v.smtp.ready ? "Mail ready" : "Mail not set"}
              </Badge>
              <Badge tone={v.slack_ready ? "ok" : "neutral"}>
                {v.slack_ready ? "Slack ready" : "Slack not connected"}
              </Badge>
              <Badge>{v.webhooks.length} webhooks</Badge>
              <Badge>{rules.length} rules</Badge>
            </div>
          )}
        </CardHeader>
      </Card>

      <Tabs value={activeTab} onValueChange={setTab} items={tabItems} className="space-y-4">
        {canViewNotify && (
          <TabContent value="connections" className="space-y-4">
            {canConn && v ? (
              <>
                <Card>
                  <CardHeader>
                    <div>
                      <CardTitle>Mail (SMTP)</CardTitle>
                      <p className="mt-0.5 text-xs text-[var(--text-muted)] m-0">
                        Passwords are stored encrypted and never returned. Usually STARTTLS on 587
                        or TLS on 465.
                      </p>
                    </div>
                    {v.smtp.ready ? (
                      <Badge tone="ok">Ready</Badge>
                    ) : (
                      <Badge tone="warn">
                        {!v.smtp.host ? "No host saved" : "No From address saved"}
                      </Badge>
                    )}
                  </CardHeader>
                  <CardBody className="space-y-4">
                    <div className="grid gap-3 sm:grid-cols-4">
                      <div className="sm:col-span-2">
                        <Label htmlFor="smtp-host">Host</Label>
                        <Input
                          id="smtp-host"
                          value={smtpHost}
                          onChange={(e) => setSmtpHost(e.target.value)}
                          placeholder="smtp.example.com"
                          autoComplete="off"
                        />
                      </div>
                      <div>
                        <Label htmlFor="smtp-tls">Security</Label>
                        <Select
                          id="smtp-tls"
                          value={smtpTls}
                          onChange={(e) => setSmtpTls(e.target.value)}
                        >
                          <option value="starttls">STARTTLS</option>
                          <option value="tls">TLS</option>
                          <option value="none">None</option>
                        </Select>
                      </div>
                      <div>
                        <Label htmlFor="smtp-port">Port</Label>
                        <Input
                          id="smtp-port"
                          type="number"
                          value={smtpPort}
                          onChange={(e) => setSmtpPort(e.target.value)}
                          placeholder={String(SMTP_DEFAULT_PORTS[smtpTls] ?? 587)}
                        />
                      </div>
                    </div>

                    <div className="grid gap-3 sm:grid-cols-2">
                      <div>
                        <Label htmlFor="smtp-user">User</Label>
                        <Input
                          id="smtp-user"
                          value={smtpUser}
                          onChange={(e) => setSmtpUser(e.target.value)}
                          placeholder="virca@example.com"
                          autoComplete="off"
                        />
                      </div>
                      <div>
                        <Label htmlFor="smtp-pass">
                          Password{" "}
                          {v.smtp.password_set && (
                            <span className="text-[var(--ok)] font-normal">(set; empty keeps)</span>
                          )}
                        </Label>
                        <div className="flex items-center gap-1.5">
                          <Input
                            id="smtp-pass"
                            type={showSmtpPassword ? "text" : "password"}
                            autoComplete="new-password"
                            value={smtpPassword}
                            onChange={(e) => setSmtpPassword(e.target.value)}
                            placeholder={v.smtp.password_set ? "unchanged" : ""}
                          />
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => setShowSmtpPassword((s) => !s)}
                          >
                            {showSmtpPassword ? "Hide" : "Show"}
                          </Button>
                        </div>
                      </div>
                    </div>

                    <div className="max-w-md">
                      <Label htmlFor="smtp-from">From address</Label>
                      <Input
                        id="smtp-from"
                        value={smtpFrom}
                        onChange={(e) => setSmtpFrom(e.target.value)}
                        placeholder="virca@example.com"
                        autoComplete="off"
                      />
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <Button variant="primary" size="sm" onClick={() => void saveSmtp()} disabled={smtpBusy}>
                        {smtpBusy ? "Saving..." : "Save mail"}
                      </Button>
                    </div>

                    <div className="border-t border-[var(--border-default)] pt-3">
                      <Label htmlFor="smtp-test-to">Send a test email (uses saved settings)</Label>
                      <div className="flex flex-wrap items-center gap-2">
                        <Input
                          id="smtp-test-to"
                          className="max-w-xs"
                          value={mailTestTo}
                          onChange={(e) => setMailTestTo(e.target.value)}
                          placeholder="you@example.com"
                        />
                        <Button
                          size="sm"
                          variant="secondary"
                          disabled={!v.smtp.ready || mailTestBusy}
                          onClick={() => void sendTestMail()}
                        >
                          <Send className="h-3.5 w-3.5" />
                          {mailTestBusy ? "Sending..." : "Send test"}
                        </Button>
                      </div>
                    </div>
                    <FieldError message={smtpErr} />
                  </CardBody>
                </Card>

                <Card>
                  <CardHeader>
                    <div>
                      <CardTitle>Outbound Webhooks</CardTitle>
                      <p className="mt-0.5 text-xs text-[var(--text-muted)] m-0">
                        Each notification is POSTed as JSON with optional{" "}
                        <code className="font-mono">X-Virca-Signature: sha256=&lt;HMAC&gt;</code>.
                        Leave address empty to keep the saved URL.
                      </p>
                    </div>
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() =>
                        setHooks((prev) => [
                          ...prev,
                          { name: "", url: "", shown: "", signed: false, secret: "" },
                        ])
                      }
                    >
                      <Plus className="h-3.5 w-3.5" />
                      Add webhook
                    </Button>
                  </CardHeader>
                  <CardBody className="space-y-3">
                    {hooks.length === 0 ? (
                      <p className="text-xs text-[var(--text-muted)] m-0">No webhooks configured.</p>
                    ) : (
                      <div className="space-y-2.5">
                        {hooks.map((h, idx) => (
                          <div
                            key={idx}
                            className="grid gap-2 rounded-lg border border-[var(--border-default)] p-3 sm:grid-cols-[140px_1fr_160px_auto] items-end"
                          >
                            <div>
                              <Label>Name</Label>
                              <Input
                                aria-label={`Webhook name ${idx + 1}`}
                                value={h.name}
                                placeholder="ops_hook"
                                onChange={(e) =>
                                  setHooks((prev) =>
                                    prev.map((x, i) => (i === idx ? { ...x, name: e.target.value } : x)),
                                  )
                                }
                              />
                            </div>
                            <div>
                              <Label>Address</Label>
                              <Input
                                aria-label={`Webhook address ${idx + 1}`}
                                value={h.url}
                                placeholder={h.shown || "https://…"}
                                onChange={(e) =>
                                  setHooks((prev) =>
                                    prev.map((x, i) => (i === idx ? { ...x, url: e.target.value } : x)),
                                  )
                                }
                              />
                            </div>
                            <div>
                              <Label>
                                Signing key{h.signed ? " (set)" : ""}
                              </Label>
                              <Input
                                aria-label={`Webhook signing key ${idx + 1}`}
                                type="password"
                                autoComplete="new-password"
                                value={h.secret}
                                placeholder={h.signed ? "empty keeps" : "optional"}
                                onChange={(e) =>
                                  setHooks((prev) =>
                                    prev.map((x, i) => (i === idx ? { ...x, secret: e.target.value } : x)),
                                  )
                                }
                              />
                            </div>
                            <div className="flex items-center gap-1.5">
                              <Button
                                size="sm"
                                variant="secondary"
                                disabled={!h.shown || hookTestBusy === h.name}
                                onClick={() => void sendTestWebhook(h.name)}
                              >
                                {hookTestBusy === h.name ? "Sending..." : "Test"}
                              </Button>
                              <Button
                                size="sm"
                                variant="ghost"
                                aria-label={`Remove webhook ${idx + 1}`}
                                onClick={() => setHooks((prev) => prev.filter((_, i) => i !== idx))}
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </Button>
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                    <FieldError message={hooksErr} />
                    <div className="flex items-center justify-between pt-1">
                      <button
                        type="button"
                        onClick={() => navigate("settings/chat")}
                        className="text-xs text-[var(--accent)] hover:underline cursor-pointer bg-transparent border-0 p-0"
                      >
                        Configure Slack connection in Chat (Slack) →
                      </button>
                      <Button variant="primary" size="sm" onClick={() => void saveWebhooks()} disabled={hooksBusy}>
                        {hooksBusy ? "Saving..." : "Save webhooks"}
                      </Button>
                    </div>
                  </CardBody>
                </Card>
              </>
            ) : (
              <Card>
                <CardBody className="text-xs text-[var(--text-muted)]">
                  Editing SMTP mail and outbound webhook connections requires the{" "}
                  <code className="font-mono">notify.connect</code> permission.
                </CardBody>
              </Card>
            )}
          </TabContent>
        )}

        {canViewNotify && (
          <TabContent value="rules" className="space-y-4">
            <Card>
              <CardHeader>
                <div>
                  <CardTitle>Shared notification rules</CardTitle>
                  <p className="mt-0.5 text-xs text-[var(--text-muted)] m-0">
                    Each rule matches events, applies include/exclude filters, and routes to
                    destinations. Preview replays the last 7 days without saving.
                  </p>
                </div>
                {canRules && (
                  <div className="flex items-center gap-2">
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() =>
                        setRules((prev) => [
                          ...prev,
                          {
                            name: "",
                            enabled: true,
                            events: ["run.failed", "run.timeout"],
                            to: [],
                          },
                        ])
                      }
                    >
                      <Plus className="h-3.5 w-3.5" />
                      Add rule
                    </Button>
                    <Button size="sm" variant="primary" onClick={() => void saveRules()} disabled={rulesBusy}>
                      {rulesBusy ? "Saving..." : "Save rules"}
                    </Button>
                  </div>
                )}
              </CardHeader>
              <CardBody className="space-y-4">
                {rules.length === 0 ? (
                  <p className="text-xs text-[var(--text-muted)] m-0">
                    No shared rules yet. People still receive notifications that concern them directly.
                  </p>
                ) : (
                  rules.map((r, idx) => {
                    const pv = previews[idx];
                    return (
                      <div
                        key={r.id || idx}
                        className="rounded-lg border border-[var(--border-default)] p-3.5 space-y-3"
                      >
                        <div className="flex flex-wrap items-end gap-3">
                          <div className="w-44">
                            <Label>Rule name</Label>
                            <Input
                              aria-label={`Rule ${idx + 1} name`}
                              disabled={!canRules}
                              value={r.name || ""}
                              placeholder="prod failures"
                              onChange={(e) =>
                                updateRule(idx, (cur) => ({ ...cur, name: e.target.value }))
                              }
                            />
                          </div>
                          <div className="w-32">
                            <Label>Level at least</Label>
                            <Select
                              aria-label={`Rule ${idx + 1} min level`}
                              disabled={!canRules}
                              value={r.min_level || ""}
                              onChange={(e) =>
                                updateRule(idx, (cur) => ({
                                  ...cur,
                                  min_level: e.target.value || undefined,
                                }))
                              }
                            >
                              <option value="">any</option>
                              <option value="info">info</option>
                              <option value="warning">warning</option>
                              <option value="critical">critical</option>
                            </Select>
                          </div>
                          <div className="w-40">
                            <Label>Send</Label>
                            <Select
                              aria-label={`Rule ${idx + 1} digest`}
                              disabled={!canRules}
                              value={r.digest || ""}
                              onChange={(e) =>
                                updateRule(idx, (cur) => ({
                                  ...cur,
                                  digest: e.target.value || undefined,
                                }))
                              }
                            >
                              {DIGEST_OPTIONS.map(([val, label]) => (
                                <option key={val} value={val}>
                                  {label}
                                </option>
                              ))}
                            </Select>
                          </div>
                          {r.digest === "day" && (
                            <div className="w-28">
                              <Label>At hour</Label>
                              <Select
                                disabled={!canRules}
                                value={String(r.digest_hour ?? 9)}
                                onChange={(e) =>
                                  updateRule(idx, (cur) => ({
                                    ...cur,
                                    digest_hour: Number(e.target.value),
                                  }))
                                }
                              >
                                {Array.from({ length: 24 }, (_, h) => (
                                  <option key={h} value={h}>
                                    {String(h).padStart(2, "0")}:00
                                  </option>
                                ))}
                              </Select>
                            </div>
                          )}
                          <label className="inline-flex items-center gap-1.5 text-xs text-[var(--text-secondary)] pb-1.5 cursor-pointer">
                            <input
                              type="checkbox"
                              disabled={!canRules}
                              checked={r.enabled !== false}
                              onChange={(e) =>
                                updateRule(idx, (cur) => ({ ...cur, enabled: e.target.checked }))
                              }
                            />
                            Enabled
                          </label>
                          <label className="inline-flex items-center gap-1.5 text-xs text-[var(--text-secondary)] pb-1.5 cursor-pointer">
                            <input
                              type="checkbox"
                              disabled={!canRules}
                              checked={Boolean(r.include_trial)}
                              onChange={(e) =>
                                updateRule(idx, (cur) => ({
                                  ...cur,
                                  include_trial: e.target.checked,
                                }))
                              }
                            />
                            Also trial work
                          </label>
                          <div className="ml-auto flex items-center gap-1.5">
                            {canRules && (
                              <>
                                <Button
                                  size="sm"
                                  variant="secondary"
                                  disabled={pv?.loading}
                                  onClick={() => void previewRule(idx)}
                                >
                                  {pv?.loading ? "Previewing..." : "Preview"}
                                </Button>
                                <Button
                                  size="sm"
                                  variant="ghost"
                                  aria-label={`Remove rule ${idx + 1}`}
                                  onClick={() =>
                                    setRules((prev) => prev.filter((_, i) => i !== idx))
                                  }
                                >
                                  <Trash2 className="h-3.5 w-3.5" />
                                </Button>
                              </>
                            )}
                          </div>
                        </div>

                        {/* Event selection matrix */}
                        <div className="rounded-lg bg-[var(--bg-subtle)]/60 p-2.5 space-y-2">
                          <div className="text-xs font-medium text-[var(--text-primary)]">
                            When <span className="font-normal text-[var(--text-muted)]">(● cannot be muted)</span>
                          </div>
                          <div className="space-y-1.5">
                            {categories.map((cat) => {
                              const allChecked = (r.events || []).some(
                                (e) => e === "*" || e === `${cat}.*`,
                              );
                              const catKinds = kinds.filter((k) => k.kind.split(".")[0] === cat);
                              return (
                                <div key={cat} className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
                                  <label className="inline-flex items-center gap-1 font-medium text-[var(--text-primary)] w-24 shrink-0 cursor-pointer">
                                    <input
                                      type="checkbox"
                                      disabled={!canRules}
                                      checked={allChecked}
                                      onChange={(e) => {
                                        const checked = e.target.checked;
                                        updateRule(idx, (cur) => {
                                          const filtered = (cur.events || []).filter(
                                            (ev) => ev !== `${cat}.*` && ev.split(".")[0] !== cat,
                                          );
                                          return {
                                            ...cur,
                                            events: checked ? [...filtered, `${cat}.*`] : filtered,
                                          };
                                        });
                                      }}
                                    />
                                    <span>{cat}</span>
                                    <span className="text-[var(--text-muted)] font-normal">all</span>
                                  </label>
                                  {catKinds.map((k) => {
                                    const checked =
                                      allChecked || (r.events || []).includes(k.kind);
                                    return (
                                      <label
                                        key={k.kind}
                                        title={k.description}
                                        className="inline-flex items-center gap-1 text-[var(--text-secondary)] cursor-pointer"
                                      >
                                        <input
                                          type="checkbox"
                                          disabled={!canRules || allChecked}
                                          checked={checked}
                                          onChange={(e) => {
                                            const on = e.target.checked;
                                            updateRule(idx, (cur) => ({
                                              ...cur,
                                              events: on
                                                ? [...new Set([...(cur.events || []), k.kind])]
                                                : (cur.events || []).filter((ev) => ev !== k.kind),
                                            }));
                                          }}
                                        />
                                        <span>{k.kind.split(".").slice(1).join(".")}</span>
                                        {!k.silence && (
                                          <span className="text-[var(--text-muted)]" title="Cannot be muted">
                                            ●
                                          </span>
                                        )}
                                      </label>
                                    );
                                  })}
                                </div>
                              );
                            })}
                          </div>
                        </div>

                        {/* Include / Exclude filters */}
                        <div className="grid gap-2 sm:grid-cols-2">
                          <div className="rounded-lg border border-[var(--border-default)] p-2.5 space-y-2">
                            <div className="text-xs font-medium text-[var(--text-primary)]">
                              Only if (comma separated; * in books, requesters, incident rules, alert labels)
                            </div>
                            <div className="grid gap-2 sm:grid-cols-2">
                              {FILTER_FIELDS.map(([key, label, help]) => (
                                <div key={key} title={help}>
                                  <Label>{label}</Label>
                                  <Input
                                    disabled={!canRules}
                                    value={formatCsv(r.include?.[key])}
                                    placeholder="any"
                                    onChange={(e) =>
                                      updateRule(idx, (cur) => ({
                                        ...cur,
                                        include: {
                                          ...(cur.include || {}),
                                          [key]: parseCsv(e.target.value),
                                        },
                                      }))
                                    }
                                  />
                                </div>
                              ))}
                            </div>
                          </div>

                          <div className="rounded-lg border border-[var(--border-default)] p-2.5 space-y-2">
                            <div className="text-xs font-medium text-[var(--text-primary)]">
                              Except (comma separated)
                            </div>
                            <div className="grid gap-2 sm:grid-cols-2">
                              {FILTER_FIELDS.map(([key, label, help]) => (
                                <div key={key} title={help}>
                                  <Label>{label}</Label>
                                  <Input
                                    disabled={!canRules}
                                    value={formatCsv(r.exclude?.[key])}
                                    placeholder="—"
                                    onChange={(e) =>
                                      updateRule(idx, (cur) => ({
                                        ...cur,
                                        exclude: {
                                          ...(cur.exclude || {}),
                                          [key]: parseCsv(e.target.value),
                                        },
                                      }))
                                    }
                                  />
                                </div>
                              ))}
                            </div>
                          </div>
                        </div>

                        {/* Destinations */}
                        <div className="space-y-2">
                          <div className="flex items-center justify-between">
                            <span className="text-xs font-medium text-[var(--text-primary)]">
                              Send to
                            </span>
                            {canRules && (
                              <Button
                                size="sm"
                                variant="secondary"
                                onClick={() =>
                                  updateRule(idx, (cur) => ({
                                    ...cur,
                                    to: [
                                      ...(cur.to || []),
                                      { kind: v?.slack_ready ? "slack" : "email", target: "" },
                                    ],
                                  }))
                                }
                              >
                                <Plus className="h-3 w-3" />
                                Add destination
                              </Button>
                            )}
                          </div>
                          {(r.to || []).length === 0 ? (
                            <p className="text-xs text-[var(--text-muted)] m-0">No destinations yet.</p>
                          ) : (
                            <div className="space-y-1.5">
                              {(r.to || []).map((dest, dIdx) => {
                                const listId = `notify-target-${idx}-${dIdx}`;
                                const suggestions = targetSuggestions(dest.kind);
                                return (
                                  <div key={dIdx} className="flex flex-wrap items-center gap-2">
                                    <Select
                                      className="w-40"
                                      disabled={!canRules}
                                      value={dest.kind}
                                      onChange={(e) =>
                                        updateRule(idx, (cur) => ({
                                          ...cur,
                                          to: (cur.to || []).map((d, j) =>
                                            j === dIdx ? { ...d, kind: e.target.value } : d,
                                          ),
                                        }))
                                      }
                                    >
                                      {DEST_KINDS.map(([k, l]) => (
                                        <option key={k} value={k}>
                                          {l}
                                        </option>
                                      ))}
                                    </Select>
                                    <Input
                                      className="max-w-xs"
                                      disabled={!canRules}
                                      list={listId}
                                      value={dest.target}
                                      placeholder={TARGET_HINTS[dest.kind] || ""}
                                      onChange={(e) =>
                                        updateRule(idx, (cur) => ({
                                          ...cur,
                                          to: (cur.to || []).map((d, j) =>
                                            j === dIdx ? { ...d, target: e.target.value } : d,
                                          ),
                                        }))
                                      }
                                    />
                                    <datalist id={listId}>
                                      {suggestions.map((s) => (
                                        <option key={s} value={s} />
                                      ))}
                                    </datalist>
                                    {canRules && (
                                      <Button
                                        size="sm"
                                        variant="ghost"
                                        aria-label={`Remove destination ${dIdx + 1}`}
                                        onClick={() =>
                                          updateRule(idx, (cur) => ({
                                            ...cur,
                                            to: (cur.to || []).filter((_, j) => j !== dIdx),
                                          }))
                                        }
                                      >
                                        <Trash2 className="h-3.5 w-3.5" />
                                      </Button>
                                    )}
                                  </div>
                                );
                              })}
                            </div>
                          )}
                        </div>

                        {/* Preview result */}
                        {pv?.error && <FieldError message={pv.error} />}
                        {pv?.data && (
                          <div
                            data-testid={`notify-preview-${idx}`}
                            className="rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)] p-2.5 text-xs space-y-1"
                          >
                            <div>
                              Last {pv.data.days} days: <strong>{pv.data.events}</strong> events →{" "}
                              <strong>{pv.data.messages_per_destination}</strong> messages per
                              destination
                              {Object.keys(pv.data.by_kind || {}).length > 0 && (
                                <span className="text-[var(--text-muted)]">
                                  {" "}
                                  (
                                  {Object.entries(pv.data.by_kind)
                                    .map(([k, n]) => `${k} ${n}`)
                                    .join(", ")}
                                  )
                                </span>
                              )}
                              {pv.data.repeats_folded > 0 && (
                                <span>, {pv.data.repeats_folded} repeats folded</span>
                              )}
                              {pv.data.silenced > 0 && <span>, {pv.data.silenced} muted</span>}
                              {pv.data.trial_skipped > 0 && (
                                <span>, {pv.data.trial_skipped} trial skipped</span>
                              )}
                            </div>
                            {pv.data.hint && (
                              <div className="text-[var(--danger)] font-medium">{pv.data.hint}</div>
                            )}
                            {pv.data.samples.length > 0 && (
                              <div className="font-mono text-[11px] text-[var(--text-secondary)] space-y-0.5 pt-1">
                                {pv.data.samples.map((s, sIdx) => (
                                  <div key={sIdx}>{s}</div>
                                ))}
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })
                )}
                <FieldError message={rulesErr} />
              </CardBody>
            </Card>

            {history.length > 0 && (
              <Card>
                <CardHeader>
                  <div className="flex items-center gap-2">
                    <History className="h-4 w-4 text-[var(--text-muted)]" />
                    <CardTitle>Rule history</CardTitle>
                  </div>
                </CardHeader>
                <CardBody className="p-0">
                  <div className="overflow-x-auto">
                    <table className="virca-table">
                      <thead>
                        <tr>
                          <th>When</th>
                          <th>Who</th>
                          <th>Change</th>
                          <th>Rules</th>
                          <th className="text-right">Action</th>
                        </tr>
                      </thead>
                      <tbody>
                        {history.slice(0, 15).map((h, i) => (
                          <tr key={h.id}>
                            <td className="text-xs text-[var(--text-muted)] whitespace-nowrap">
                              {when(h.ms)}
                            </td>
                            <td>{h.by}</td>
                            <td className="text-[var(--text-secondary)]">{h.note || "—"}</td>
                            <td>{Array.isArray(h.value) ? h.value.length : 0}</td>
                            <td className="text-right">
                              {i === 0 ? (
                                <Badge tone="ok">current</Badge>
                              ) : canRules ? (
                                <Button
                                  size="sm"
                                  variant="secondary"
                                  onClick={() => setRevertTarget(h)}
                                >
                                  <RotateCcw className="h-3.5 w-3.5" />
                                  Revert
                                </Button>
                              ) : null}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </CardBody>
              </Card>
            )}

            {kinds.length > 0 && (
              <Card>
                <CardHeader>
                  <CardTitle>Notification items catalog</CardTitle>
                </CardHeader>
                <CardBody className="p-0">
                  <div className="overflow-x-auto">
                    <table className="virca-table">
                      <thead>
                        <tr>
                          <th>Item</th>
                          <th>Level</th>
                          <th>Sent by rules</th>
                          <th>Permission</th>
                          <th>Mutable</th>
                        </tr>
                      </thead>
                      <tbody>
                        {kinds.map((k) => {
                          const matchedRules = rules
                            .filter(
                              (r) =>
                                r.enabled !== false &&
                                (r.events || []).some((ev) => kindMatchesPattern(ev, k.kind)),
                            )
                            .map((r) => r.name || r.id || "unnamed");
                          return (
                            <tr key={k.kind}>
                              <td>
                                <span className="font-mono text-xs">{k.kind}</span>
                                <div className="text-[11px] text-[var(--text-muted)]">
                                  {k.description}
                                </div>
                              </td>
                              <td>
                                <Badge tone={levelTone(k.level)}>{k.level}</Badge>
                              </td>
                              <td>
                                {matchedRules.length > 0 ? (
                                  <div className="flex flex-wrap gap-1">
                                    {matchedRules.map((name, i) => (
                                      <Badge key={i} tone="ok">
                                        {name}
                                      </Badge>
                                    ))}
                                  </div>
                                ) : (
                                  <span className="text-xs text-[var(--text-muted)]">
                                    personal only
                                  </span>
                                )}
                              </td>
                              <td className="font-mono">{k.perm}</td>
                              <td>{k.silence ? "yes" : "no"}</td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                </CardBody>
              </Card>
            )}
          </TabContent>
        )}

        <TabContent value="silences" className="space-y-4">
          <Card>
            <CardHeader>
              <div>
                <CardTitle>Active silences</CardTitle>
                <p className="mt-0.5 text-xs text-[var(--text-muted)] m-0">
                  Muted notifications are still recorded and counted, but nobody is messaged.
                  Approval requests, deploy requests, and security notifications are never muted.
                </p>
              </div>
            </CardHeader>
            <CardBody className="p-0">
              {activeSilences.length === 0 ? (
                <p className="p-4 text-xs text-[var(--text-muted)] m-0">Nothing is muted.</p>
              ) : (
                <div className="overflow-x-auto">
                  <table className="virca-table">
                    <thead>
                      <tr>
                        <th>Scope</th>
                        <th>Reason</th>
                        <th>Ends</th>
                        <th className="text-right">Muted</th>
                        <th className="text-right">Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {activeSilences.map((s) => (
                        <tr key={s.id}>
                          <td>
                            <div className="flex flex-wrap gap-1">
                              {(s.scope.events || []).length > 0 ? (
                                (s.scope.events || []).map((ev) => <Badge key={ev}>{ev}</Badge>)
                              ) : (
                                <Badge>all mutable</Badge>
                              )}
                              {Object.entries(s.scope.filter || {}).flatMap(([k, vals]) =>
                                ((vals as string[] | undefined) || []).map((val: string) => (
                                  <Badge key={`${k}:${val}`} tone="accent">
                                    {k}: {val}
                                  </Badge>
                                )),
                              )}
                            </div>
                          </td>
                          <td>
                            <div>{s.reason}</div>
                            <div className="text-[11px] text-[var(--text-muted)]">
                              {s.created_by} · {ago(s.created_ms)}
                            </div>
                          </td>
                          <td className="text-xs whitespace-nowrap">
                            <div>
                              in <strong>{formatRemaining(s.until_ms)}</strong>
                            </div>
                            <div className="text-[11px] text-[var(--text-muted)]">
                              {when(s.until_ms)}
                            </div>
                          </td>
                          <td className="text-right">{s.muted}</td>
                          <td className="text-right">
                            <Button
                              size="sm"
                              variant="secondary"
                              disabled={endingSilenceId === s.id}
                              onClick={() => void endSilence(s.id)}
                            >
                              {endingSilenceId === s.id ? "Ending..." : "End now"}
                            </Button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </CardBody>
          </Card>

          {(canSilence || canSelf) && (
            <Card>
              <CardHeader>
                <div>
                  <CardTitle>Mute notifications</CardTitle>
                  <p className="mt-0.5 text-xs text-[var(--text-muted)] m-0">
                    Leave a field empty to match everything in that dimension. Maximum duration is 7
                    days.{" "}
                    {!canSilence && (
                      <strong>You can only mute notifications you requested yourself.</strong>
                    )}
                  </p>
                </div>
              </CardHeader>
              <CardBody className="space-y-3">
                {silenceableCategories.length > 0 && (
                  <div>
                    <Label>Categories (none checked = every mutable category)</Label>
                    <div className="flex flex-wrap gap-3 text-xs">
                      {silenceableCategories.map((cat) => (
                        <label
                          key={cat}
                          className="inline-flex items-center gap-1.5 text-[var(--text-secondary)] cursor-pointer"
                        >
                          <input
                            type="checkbox"
                            checked={silenceCats.includes(cat)}
                            onChange={(e) => {
                              const checked = e.target.checked;
                              setSilenceCats((prev) =>
                                checked ? [...prev, cat] : prev.filter((c) => c !== cat),
                              );
                            }}
                          />
                          {cat}
                        </label>
                      ))}
                    </div>
                  </div>
                )}

                <div className="grid gap-3 sm:grid-cols-4">
                  <div>
                    <Label htmlFor="silence-groups">Groups</Label>
                    <Input
                      id="silence-groups"
                      value={silenceGroups}
                      onChange={(e) => setSilenceGroups(e.target.value)}
                      placeholder="db, prod"
                    />
                  </div>
                  <div>
                    <Label htmlFor="silence-tags">Host tags</Label>
                    <Input
                      id="silence-tags"
                      value={silenceTags}
                      onChange={(e) => setSilenceTags(e.target.value)}
                      placeholder="env=prod"
                    />
                  </div>
                  <div>
                    <Label htmlFor="silence-books">Books (*)</Label>
                    <Input
                      id="silence-books"
                      value={silenceBooks}
                      onChange={(e) => setSilenceBooks(e.target.value)}
                      placeholder="nginx-*"
                    />
                  </div>
                  <div>
                    <Label htmlFor="silence-requesters">Requesters (*)</Label>
                    <Input
                      id="silence-requesters"
                      value={silenceRequesters}
                      onChange={(e) => setSilenceRequesters(e.target.value)}
                      placeholder="kim, mcp:*"
                    />
                  </div>
                </div>

                <div className="grid gap-3 sm:grid-cols-[180px_1fr]">
                  <div>
                    <Label htmlFor="silence-hours">Duration</Label>
                    <Select
                      id="silence-hours"
                      value={String(silenceHours)}
                      onChange={(e) => setSilenceHours(Number(e.target.value))}
                    >
                      {SILENCE_DURATIONS.map(([h, label]) => (
                        <option key={h} value={h}>
                          {label}
                        </option>
                      ))}
                    </Select>
                  </div>
                  <div>
                    <Label htmlFor="silence-reason">Reason</Label>
                    <Input
                      id="silence-reason"
                      value={silenceReason}
                      onChange={(e) => setSilenceReason(e.target.value)}
                      placeholder="maintenance on db1"
                    />
                  </div>
                </div>

                <FieldError message={silenceErr} />
                <div>
                  <Button
                    variant="primary"
                    size="sm"
                    disabled={silenceBusy}
                    onClick={() => void createSilence()}
                  >
                    {silenceBusy ? "Muting..." : "Mute"}
                  </Button>
                </div>
              </CardBody>
            </Card>
          )}

          {endedSilences.length > 0 && (
            <Card>
              <CardHeader>
                <CardTitle>Ended silences ({endedSilences.length})</CardTitle>
              </CardHeader>
              <CardBody className="p-0">
                <div className="overflow-x-auto">
                  <table className="virca-table">
                    <thead>
                      <tr>
                        <th>Scope</th>
                        <th>Reason</th>
                        <th>Ended</th>
                        <th className="text-right">Muted</th>
                      </tr>
                    </thead>
                    <tbody>
                      {endedSilences.slice(0, 15).map((s) => (
                        <tr key={s.id} className="opacity-70">
                          <td>
                            {(s.scope.events || []).length > 0
                              ? (s.scope.events || []).join(", ")
                              : "all mutable"}
                          </td>
                          <td>
                            {s.reason}{" "}
                            <span className="text-xs text-[var(--text-muted)]">({s.created_by})</span>
                          </td>
                          <td className="text-xs text-[var(--text-muted)] whitespace-nowrap">
                            {when(s.ended_ms || s.until_ms)}
                          </td>
                          <td className="text-right">{s.muted}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </CardBody>
            </Card>
          )}
        </TabContent>

        {canViewNotify && (
          <TabContent value="log">
            <Card>
              <CardHeader>
                <div>
                  <CardTitle>Delivery log</CardTitle>
                  <p className="mt-0.5 text-xs text-[var(--text-muted)] m-0">
                    Recent notification events and delivery outcomes.
                  </p>
                </div>
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => void qc.invalidateQueries({ queryKey: ["settings", "notify", "log"] })}
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  Refresh
                </Button>
              </CardHeader>
              <CardBody className="p-0">
                {logEvents.length === 0 ? (
                  <p className="p-4 text-xs text-[var(--text-muted)] m-0">
                    No notification deliveries recorded yet.
                  </p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="virca-table">
                      <thead>
                        <tr>
                          <th>When</th>
                          <th>Notification</th>
                          <th>Sent to</th>
                        </tr>
                      </thead>
                      <tbody>
                        {logEvents.slice(0, 50).map((ev) => (
                          <tr key={ev.id}>
                            <td className="text-xs text-[var(--text-muted)] whitespace-nowrap">
                              {when(ev.ms)}
                            </td>
                            <td>
                              <div className="flex flex-wrap items-center gap-1.5">
                                <Badge tone={levelTone(ev.level)}>{ev.level}</Badge>
                                <span className="text-xs font-mono">{ev.kind}</span>
                                <span>{ev.title}</span>
                                {ev.count > 1 && (
                                  <span className="text-xs text-[var(--text-muted)]">×{ev.count}</span>
                                )}
                                {ev.silenced > 0 && <Badge>muted</Badge>}
                              </div>
                            </td>
                            <td>
                              {ev.deliveries.length > 0 ? (
                                <div className="flex flex-wrap gap-1">
                                  {ev.deliveries.map((d, i) => (
                                    <span key={i} title={d.error || d.status}>
                                      <Badge
                                        tone={
                                          d.status === "sent"
                                            ? "ok"
                                            : d.status === "failed"
                                              ? "danger"
                                              : "warn"
                                        }
                                      >
                                        {d.kind} {d.target}
                                      </Badge>
                                    </span>
                                  ))}
                                </div>
                              ) : (
                                <span className="text-xs text-[var(--text-muted)]">nobody</span>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </CardBody>
            </Card>
          </TabContent>
        )}
      </Tabs>

      <ConfirmDialog
        open={Boolean(revertTarget)}
        onOpenChange={(v) => {
          if (!v && !revertBusy) setRevertTarget(null);
        }}
        title={revertTarget ? `Revert notification rules to #${revertTarget.id}?` : "Revert rules?"}
        description="This restores the selected notification rules snapshot and records a new history entry."
        confirmLabel="Revert"
        confirmVariant="primary"
        busy={revertBusy}
        onConfirm={handleConfirmRevert}
      />
    </div>
  );
}
