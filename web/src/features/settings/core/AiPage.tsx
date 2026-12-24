// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "../../../api/client";
import type { MeResponse } from "../../../api/types";
import { Badge } from "../../../components/ui/Badge";
import { Button } from "../../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, Skeleton } from "../../../components/ui/Card";
import { ConfirmDialog } from "../../../components/ui/Dialog";
import { FieldError, Input, Label, Select } from "../../../components/ui/Input";
import type { SchedulesListResponse } from "../../schedules/SchedulesPage";
import { useToast } from "../../../components/ui/Toast";

import { AiProfilesSection } from "./AiProfilesSection";
import { ModelCombobox } from "./ModelCombobox";
import { ConnectionFeedback, probeConnection, providers, type Provider, type ProviderDefaults, type ProbeResult } from "./aiConnection";

const endpoint = "/api/settings/llm";
const settingsKey = ["governance", "settings", "llm"];
const limits = [
  ["daily_max_tokens", "Daily max tokens"],
  ["daily_max_cost_usd", "Daily max cost (USD)"],
  ["ask_max_tokens", "Max tokens per Ask"],
  ["ask_max_cost_usd", "Max cost per Ask (USD)"],
  ["ask_max_turns", "Max turns per Ask", 100],
  ["max_calls_per_run", "Max AI calls per run", 1000],
] as const;

type Connection = { model: string; base_url: string };
type LlmSettings = Connection & Record<typeof limits[number][0], number> & {
  configured: boolean;
  shared_configured?: boolean;
  schedule_read_only_configured?: boolean;
  schedule_propose_configured?: boolean;
  key_hint: string;
  provider: Provider;
  provider_defaults: ProviderDefaults;
  ai_enabled: boolean;
  ask_configured: boolean;
  incident_configured: boolean;
  today_usage: { tokens: number; cost_usd: number; calls: number; schedule_cost_usd: number };
  can_edit: boolean;
  /** Set when VSERV cannot reach VPILOT, which keeps the AI settings: only the switch is shown. */
  pilot_error?: string;
};


export function AiPage({ me }: { me: MeResponse }) {
  const [revision, setRevision] = useState(0);
  const { data, error } = useQuery({
    queryKey: settingsKey,
    queryFn: () => api.get<LlmSettings>(endpoint),
  });
  const schedules = useQuery({
    queryKey: ["schedules"],
    queryFn: () => api.get<SchedulesListResponse>("/api/schedules"),
    enabled: me.permissions.includes("view"),
    refetchInterval: 30_000,
  });
  const affected = schedules.data?.schedules.filter((x) => x.kind === "ask" && x.enabled).map((x) => x.name) ?? [];
  if (!data) return error ? <FieldError message={error.message} /> : <Skeleton className="h-32 w-full" />;

  // Only a successful save resets the draft. Usage and key hints can refresh independently.
  return (
    <div className="virca-sections">
      <AiSwitch settings={data} affected={affected} />
      {data.pilot_error ? (
        <FieldError message={`VPILOT, which keeps the AI settings and runs AI work, is not reachable: ${data.pilot_error}. Check it with bin/virca.sh status vpilot.`} />
      ) : (
        <>
          <AiForm key={revision} settings={data} affected={affected} onSaved={() => setRevision((n) => n + 1)} />
          <AiProfilesSection shared={data} />
        </>
      )}
    </div>
  );
}

const offFails = "Ask requests (Web, Slack, Webhook), AI schedules, incident AI actions, AI threads, and ai_ask / ai_struct in ActionBooks and ActionFlows";

function AiSwitch({ settings, affected }: { settings: LlmSettings; affected: string[] }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [confirmOff, setConfirmOff] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const on = settings.ai_enabled;

  async function set(enabled: boolean) {
    setBusy(true);
    setError("");
    try {
      const saved = await api.put<LlmSettings>(endpoint, { ai_enabled: enabled });
      qc.setQueryData(settingsKey, saved);
      for (const queryKey of [["overview"], ["ask"]]) void qc.invalidateQueries({ queryKey });
      toast.push(enabled ? "AI turned on." : "AI turned off.", "ok");
      setConfirmOff(false);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardBody className="flex flex-wrap items-center gap-3">
        <strong className="text-sm">AI</strong>
        <Badge tone={on ? "ok" : "danger"}>{on ? "AI on" : "AI off"}</Badge>
        {settings.can_edit && (
          <Button variant={on ? "danger" : "primary"} disabled={busy}
            onClick={() => (on ? setConfirmOff(true) : void set(true))}>
            {on ? "Turn AI off" : "Turn AI on"}
          </Button>
        )}
        {!on && (
          <div role="alert" className="basis-full rounded border border-[var(--warn-border)] bg-[var(--warn-soft)] p-2 text-xs text-[var(--warn-ink)] [overflow-wrap:anywhere]">
            <strong>AI is off (disabled by admin).</strong> These fail at once with "ai disabled": {offFails}.
            {affected.length > 0 && ` ${affected.length} enabled AI ${affected.length === 1 ? "schedule" : "schedules"} will fail.`}
          </div>
        )}
        {error && <FieldError message={error} />}
      </CardBody>
      <ConfirmDialog open={confirmOff} onOpenChange={setConfirmOff} title="Turn AI off?"
        description={`Every AI entry point will fail at once until AI is turned on again: ${offFails}. A model call already running finishes; nothing runs after it.`}
        confirmLabel="Turn AI off" confirmVariant="danger" busy={busy} onConfirm={() => void set(false)} />
    </Card>
  );
}

function AiForm({ settings, affected, onSaved }: { settings: LlmSettings; affected: string[]; onSaved: () => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [provider, setProvider] = useState(settings.provider);
  const [drafts, setDrafts] = useState(() => ({
    ...settings.provider_defaults,
    [settings.provider]: { model: settings.model, base_url: settings.base_url },
  }));
  const [apiKey, setApiKey] = useState("");
  const [busy, setBusy] = useState<"save" | "test" | "remove" | null>(null);
  const [error, setError] = useState("");
  const [test, setTest] = useState<ProbeResult | null>(null);
  const [confirm, setConfirm] = useState(false);
  const [pendingSwitch, setPendingSwitch] = useState<FormData | null>(null);
  const sharedConfigured = settings.shared_configured ?? settings.configured;
  const usage = settings.today_usage;
  const draft = drafts[provider];
  const defaults = settings.provider_defaults[provider];
  const hint = provider === settings.provider && settings.key_hint.trim();

  const switching = provider !== settings.provider;
  const losesKey = switching && Boolean(settings.key_hint);
  const connectionChanged = switching || draft.model !== settings.model ||
    draft.base_url !== settings.base_url || Boolean(apiKey.trim());

  function connection() {
    return {
      provider,
      model: draft.model.trim(),
      base_url: draft.base_url.trim(),
      ...(apiKey.trim() ? { api_key: apiKey.trim() } : {}),
    };
  }

  async function testConnection() {
    setBusy("test");
    setTest(null);
    setTest(await probeConnection({
      ...connection(),
      model: draft.model.trim() || defaults.model,
      base_url: draft.base_url.trim() || defaults.base_url,
    }, connectionChanged));
    setBusy(null);
  }

  async function save(form?: FormData) {
    setBusy(form ? "save" : "remove");
    setError("");
    setTest(null);
    try {
      const body = form ? {
        ...connection(),
        ...Object.fromEntries(limits.map(([key]) => [key, Number(form.get(key))])),
      } : { remove_key: true };
      const saved = await api.put<LlmSettings>(endpoint, body);
      qc.setQueryData(settingsKey, saved);
      if (form) onSaved();
      toast.push(form ? "AI settings saved." : "API key removed.", "ok");
      for (const queryKey of [settingsKey, ["settings", "ai-profiles"], ["overview"], ["ask"]]) {
        void qc.invalidateQueries({ queryKey });
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to save AI settings");
    } finally {
      setApiKey("");
      setConfirm(false);
      setPendingSwitch(null);
      setBusy(null);
    }
  }

  return (
    <Card>
      <CardHeader className="flex-wrap">
        <div>
          <CardTitle>AI for Ask, ActionBooks and ActionFlows</CardTitle>
          <p className="mt-1 text-xs text-[var(--text-muted)]">
            Built-in Ask, ai_ask and ai_struct can send host and execution data to the configured
            external provider unless you use a loopback endpoint. vserv stores API keys encrypted.
          </p>
        </div>
        <Badge tone={sharedConfigured ? "ok" : "warn"}>
          Saved · {providers[settings.provider]} · {sharedConfigured ? "configured" : "not configured"}
        </Badge>
      </CardHeader>
      <CardBody className="space-y-4">
        <p className="text-xs text-[var(--text-secondary)]">
          Today · {usage.calls.toLocaleString()} calls · {usage.tokens.toLocaleString()} tokens ·
          {" "}${usage.cost_usd.toFixed(4)} total · ${usage.schedule_cost_usd.toFixed(4)} from schedules
        </p>
        <form onSubmit={(e) => {
          e.preventDefault();
          const form = new FormData(e.currentTarget);
          if (losesKey) setPendingSwitch(form);
          else void save(form);
        }}>
          <fieldset disabled={!settings.can_edit || !!busy} className="space-y-3">
            <div className="flex items-center gap-2">
              <h3 className="section-title">Shared AI provider</h3>
              {connectionChanged && <Badge tone="warn">Unsaved changes</Badge>}
            </div>
            <div className="grid gap-3 md:grid-cols-2" onChange={() => setTest(null)}>
              <div>
                <Label htmlFor="ai-provider">Provider</Label>
                <Select id="ai-provider" value={provider} onChange={(e) => {
                  setProvider(e.target.value as Provider);
                  setApiKey("");
                  setError("");
                }}>
                  {Object.entries(providers).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
                </Select>
              </div>
              <div>
                <Label htmlFor="ai-model">Model</Label>
                <ModelCombobox id="ai-model" value={draft.model} defaults={defaults}
                  target={{ ...connection(), base_url: draft.base_url.trim() || defaults.base_url }}
                  onChange={(model) => {
                    setTest(null);
                    setDrafts({ ...drafts, [provider]: { ...draft, model } });
                  }} />
              </div>
              <div className="min-w-0">
                <Label htmlFor="ai-base-url">API base URL</Label>
                <Input id="ai-base-url" value={draft.base_url} placeholder={defaults.base_url}
                  onChange={(e) => setDrafts({ ...drafts, [provider]: { ...draft, base_url: e.target.value } })} />
              </div>
              <div className="min-w-0">
                <Label htmlFor="ai-api-key">API key{hint && ` (stored key · …${hint})`}</Label>
                <Input id="ai-api-key" type="password" autoComplete="off" value={apiKey}
                  placeholder={hint ? "Leave empty to keep the stored key" : provider === "openai" ? "Optional for localhost" : ""}
                  onChange={(e) => setApiKey(e.target.value)} />
                {hint && !apiKey.trim() && (draft.base_url.trim() || defaults.base_url) !== settings.base_url && (
                  <p className="mt-1 text-xs text-[var(--warn-ink)]">
                    If you change the scheme, host, or port, enter an API key or remove the stored key
                    before testing or saving. Changing only the path keeps the stored key.
                  </p>
                )}
              </div>
            </div>
            {settings.can_edit && (
              <div className="flex flex-wrap gap-2">
                <Button onClick={testConnection}>{busy === "test" ? "Testing..." : "Test connection"}</Button>
                {hint && <Button variant="danger" onClick={() => setConfirm(true)}>Remove key</Button>}
              </div>
            )}
            <ConnectionFeedback result={test} />
            <div className="border-t border-[var(--border-default)] pt-3">
              <h3 className="section-title">Ask requests and incident AI</h3>
              {!settings.ai_enabled ? (
                <p className="mt-1 text-xs text-[var(--text-secondary)]">AI is off (disabled by admin). Turn it on above.</p>
              ) : settings.ask_configured && settings.incident_configured ? (
                <p className="mt-1 text-xs text-[var(--text-secondary)]">VSERV handles Ask requests, AI schedules and incident AI actions with the AI API.</p>
              ) : (
                <div role="alert" className="mt-2 rounded border border-[var(--warn-border)] bg-[var(--warn-soft)] p-2 text-xs text-[var(--warn-ink)] [overflow-wrap:anywhere]">
                  <strong>AI API is not configured.</strong>{" "}
                  {!settings.ask_configured && "New Ask requests are refused and queued ones fail. "}
                  {!settings.incident_configured && "Incident AI actions fail. "}
                  {!settings.ask_configured && affected.length > 0 && <>
                    {affected.length} enabled AI {affected.length === 1 ? "schedule" : "schedules"} will fail:{" "}
                    {affected.slice(0, 3).map((name) => name.length > 50 ? name.slice(0, 49) + "…" : name).join(", ")}
                    {affected.length > 3 && ` and ${affected.length - 3} more`}.{" "}
                  </>}
                  Add an AI profile (provider, model, API key) here.
                </div>
              )}
            </div>
            <div className="border-t border-[var(--border-default)] pt-3">
              <h3 className="section-title">Budgets and limits</h3>
              <p className="mt-1 text-xs text-[var(--text-muted)]">Set a token or cost limit to 0 for unlimited use.</p>
            </div>
            <div className="grid gap-3 md:grid-cols-2">
              {limits.map(([key, label, max]) => (
                <div key={key}>
                  <Label htmlFor={key}>{label}</Label>
                  <Input id={key} name={key} type="number" required min={max ? 1 : 0} max={max}
                    step={key.endsWith("_usd") ? "any" : 1} defaultValue={settings[key]} />
                </div>
              ))}
            </div>
            {losesKey && (
              <p role="alert" className="rounded border border-[var(--warn-border)] bg-[var(--warn-soft)] p-2 text-sm font-medium text-[var(--warn-ink)]">
                Saving {providers[provider]} will remove the stored {providers[settings.provider]} API key.
              </p>
            )}
            <FieldError message={error} />
            {settings.can_edit && (
              <Button variant="primary" type="submit">
                {busy === "save" ? "Saving..." : "Save"}
              </Button>
            )}
          </fieldset>
        </form>
      </CardBody>
      <ConfirmDialog open={pendingSwitch !== null} onOpenChange={(open) => { if (!open) setPendingSwitch(null); }}
        title={`Switch to ${providers[provider]}?`}
        description={`Saving will permanently remove the stored ${providers[settings.provider]} API key.`}
        confirmLabel="Switch and remove key" confirmVariant="danger" busy={!!busy}
        onConfirm={() => { if (pendingSwitch) void save(pendingSwitch); }} />
      <ConfirmDialog open={confirm} onOpenChange={setConfirm} title="Remove LLM API key?"
        description="Built-in Ask and AI steps that require this key will stop working."
        confirmLabel="Remove key" confirmVariant="danger" busy={!!busy} onConfirm={() => save()} />
    </Card>
  );
}
