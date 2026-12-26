// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus } from "lucide-react";
import { useState, type FormEvent } from "react";
import { api } from "../../../src/api/client";
import { Badge } from "../../../src/components/ui/Badge";
import { Button } from "../../../src/components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, Skeleton } from "../../../src/components/ui/Card";
import { ConfirmDialog, Dialog } from "../../../src/components/ui/Dialog";
import { FieldError, Input, Label, Select } from "../../../src/components/ui/Input";
import { useToast } from "../../../src/components/ui/Toast";
import { ModelCombobox } from "./ModelCombobox";
import { ConnectionFeedback, probeConnection, providers, type Provider, type ProviderDefaults, type ProbeResult } from "./aiConnection";

type Tier = "fast" | "strong";
type Shared = {
  provider: Provider;
  provider_defaults: ProviderDefaults;
  base_url: string;
  key_hint: string;
};
interface Profile {
  name: string;
  tier: Tier;
  provider: Provider;
  model: string;
  base_url: string;
  configured: boolean;
  key_hint: string;
  inherits_default_key: boolean;
  fallback_profile: string;
  price_in: number | null;
  price_out: number | null;
}
interface Route {
  configured: string | null;
  default_tier: Tier;
  effective_profile: string;
  effective_provider: Provider;
  effective_model: string;
  effective_configured: boolean;
}
interface Profiles {
  profiles: Profile[];
  routes: Record<string, Route>;
  can_edit: boolean;
}

const profilesKey = ["settings", "ai-profiles"];
const endpoint = "/api/profiles";
const tasks: Record<string, [label: string, description: string, reserved?: boolean]> = {
  book_ai: ["ActionBook ai_ask / ai_struct", 'Books can override per step with { tier = "strong" } or { profile = "..." }.'],
  schedule: ["AI schedules", "Watch hosts and act within the Run-as role and allowed severity."],
  ask_ticket: ["Ask requests (Web / Slack / Webhook)", "Handle incoming requests with the built-in runner."],
  ask_interactive: ["Interactive AI threads", "Respond in ongoing conversations."],
  incident_remediate: ["Incident remediation", "Plan corrective actions for incidents."],
  approval: ["AI approver", "Decide run approvals in place of a person (VIRCA's AI approver)."],
  incident_triage: ["Incident triage", "Assess new incidents.", true],
  compaction: ["Context compaction", "Condense long conversations.", true],
};

function suggested(defaults: ProviderDefaults[Provider], tier: Tier) {
  const match = tier === "fast" ? /haiku|flash|mini|nano/i : /opus|sonnet|pro|^gpt-5$/i;
  return defaults.models?.find((model) => match.test(model)) ?? defaults.model;
}

function TierBadge({ tier }: { tier: Tier }) {
  return <Badge tone={tier === "strong" ? "accent" : "neutral"}>{tier}</Badge>;
}

function KeyBadge({ profile: p }: { profile: Profile }) {
  if (!p.configured) return <Badge tone="warn">Key required</Badge>;
  if (p.key_hint) return <Badge>Own key · …{p.key_hint}</Badge>;
  return <Badge>{p.inherits_default_key ? "Inherits shared key" : "Loopback"}</Badge>;
}

type Editor = { existing?: Profile; preset?: Tier };

function ProfileEditor({ shared, profiles, editor, close, onSaved }: {
  shared: Shared;
  profiles: Profile[];
  editor: Editor;
  close: () => void;
  onSaved: () => Promise<void>;
}) {
  const { existing, preset } = editor;
  const [name, setName] = useState(existing?.name ?? preset ?? "");
  const reservedName = !existing && name.toLowerCase() === "default";
  const [tier, setTier] = useState<Tier>(existing?.tier ?? preset ?? "fast");
  const [provider, setProvider] = useState(existing?.provider ?? shared.provider);
  const defaults = shared.provider_defaults[provider];
  const [model, setModel] = useState(existing?.model ?? suggested(defaults, tier));
  const [base, setBase] = useState(existing?.base_url ?? shared.base_url);
  const [apiKey, setApiKey] = useState("");
  const [remove, setRemove] = useState(false);
  const [fallback, setFallback] = useState(existing?.fallback_profile ?? "");
  const [busy, setBusy] = useState<"test" | "save" | null>(null);
  const [error, setError] = useState("");
  const [test, setTest] = useState<ProbeResult | null>(null);
  const ownKey = existing?.provider === provider && existing.key_hint;
  const inherited = shared.provider === provider && shared.key_hint;
  const effectiveBase = base.trim() || defaults.base_url;
  const target = {
    provider, base_url: effectiveBase,
    profile: remove ? undefined : existing?.name,
    api_key: apiKey.trim() || undefined,
  };
  const dirty = !existing || provider !== existing.provider || model !== existing.model ||
    effectiveBase !== existing.base_url || Boolean(apiKey.trim()) || remove;

  async function probe() {
    setBusy("test");
    setTest(null);
    setTest(await probeConnection({ ...target, model: model.trim() || defaults.model }, dirty));
    setBusy(null);
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (reservedName) return;
    if (!existing && profiles.some((p) => p.name === name)) {
      setError("This profile already exists. Choose another name or edit it.");
      return;
    }
    const fields = new FormData(event.currentTarget);
    const price = (key: string) => fields.get(key) ? Number(fields.get(key)) : null;
    setBusy("save");
    setError("");
    try {
      await api.put(`${endpoint}/${encodeURIComponent(name)}`, {
        provider, model: model.trim(), base_url: base.trim(), tier, fallback_profile: fallback,
        price_in: price("price_in"), price_out: price("price_out"),
        ...(remove ? { remove_key: true } : { api_key: target.api_key }),
      });
      await onSaved();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not save profile.");
      setBusy(null);
    }
  }

  return (
    <Dialog open onOpenChange={(open) => { if (!open && !busy) close(); }}
      title={existing ? `Edit profile · ${name}` : "Add model profile"}
      description="Set a model and connection for this profile." maxWidth="max-w-xl"
      footer={<>
        <Button onClick={close} disabled={!!busy}>Cancel</Button>
        <Button type="submit" form="profile-form" variant="primary" disabled={!!busy}>
          {busy === "save" ? "Saving…" : "Save profile"}
        </Button>
      </>}>
      <form id="profile-form" onSubmit={submit}>
        <fieldset className="space-y-4 px-1 py-1" disabled={!!busy}>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <Label htmlFor="profile-name">Name</Label>
              <Input id="profile-name" required readOnly={!!existing} maxLength={32} pattern="[a-z0-9_\-]+"
                title="Use lowercase letters, digits, underscores or hyphens." value={name} placeholder="e.g. support"
                onChange={(e) => { setName(e.target.value); setError(""); }} />
            </div>
            <div>
              <Label htmlFor="profile-tier">Tier</Label>
              <Select id="profile-tier" value={tier} onChange={(e) => setTier(e.target.value as Tier)}>
                <option value="fast">fast</option><option value="strong">strong</option>
              </Select>
            </div>
          </div>
          <div onChange={() => setTest(null)} className="space-y-3">
            <div>
              <Label htmlFor="profile-provider">Provider</Label>
              <Select id="profile-provider" value={provider} onChange={(e) => {
                const next = e.target.value as Provider;
                setProvider(next);
                setModel(suggested(shared.provider_defaults[next], tier));
                setBase(next === shared.provider ? shared.base_url : "");
                setApiKey("");
                setRemove(false);
              }}>
                {Object.entries(providers).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
              </Select>
            </div>
            <div>
              <Label htmlFor="profile-model">Model</Label>
              <ModelCombobox id="profile-model" value={model} defaults={defaults} target={target}
                onChange={(value) => { setModel(value); setTest(null); }} />
            </div>
            <div>
              <Label htmlFor="profile-base">API base URL</Label>
              <Input id="profile-base" value={base} placeholder={defaults.base_url} onChange={(e) => setBase(e.target.value)} />
            </div>
            <div>
              <Label htmlFor="profile-key">API key{ownKey && ` · …${ownKey}`}</Label>
              <div className="flex items-center gap-2">
                <Input id="profile-key" type="password" autoComplete="off" value={apiKey}
                  disabled={remove} onChange={(e) => setApiKey(e.target.value)} />
                {ownKey && <Button variant={remove ? "secondary" : "danger"} size="sm"
                  onClick={() => { setRemove(!remove); setApiKey(""); setTest(null); }}>
                  {remove ? "Undo removal" : "Remove key"}
                </Button>}
              </div>
              <p className="mt-1 text-xs text-[var(--text-secondary)]">
                {remove ? "Saving will remove this profile’s key." :
                  ownKey ? "Leave empty to keep the stored key." :
                  inherited ? `Leave empty to reuse the shared ${providers[provider]} key.` :
                  provider === "openai" ? "Optional for a loopback endpoint." : "Enter a key to enable this provider."}
              </p>
              {existing?.key_hint && existing.provider !== provider && (
                <p className="mt-1 text-xs text-[var(--warn-ink)]">Changing provider removes the stored profile key on save.</p>
              )}
              {!apiKey.trim() && (ownKey && !remove ? effectiveBase !== existing?.base_url : inherited && effectiveBase !== shared.base_url) && (
                <p className="mt-1 text-xs text-[var(--warn-ink)]">
                  If you change the scheme, host, or port, enter a profile API key
                  {ownKey && !remove ? " or remove the stored profile key" : " instead of using the shared key"}
                  {" "}before fetching models, testing, or saving. Changing only the path keeps the current key.
                </p>
              )}
            </div>
          </div>
          <Button onClick={probe}>{busy === "test" ? "Testing…" : "Test connection"}</Button>
          <ConnectionFeedback result={test} />
          <details className="border-t border-[var(--line-subtle)] pt-3">
            <summary className="cursor-pointer text-sm font-medium">Advanced</summary>
            <div className="mt-3">
              <Label htmlFor="profile-fallback">Fallback profile</Label>
              <Select id="profile-fallback" value={fallback} onChange={(e) => setFallback(e.target.value)}>
                <option value="">None</option>
                {name !== "default" && <option value="default">Shared default</option>}
                {profiles.filter((p) => p.name !== name && p.name !== "default").map((p) =>
                  <option key={p.name} value={p.name}>{p.name}</option>)}
              </Select>
            </div>
            <div className="mt-3 grid grid-cols-2 gap-3">
              {(["price_in", "price_out"] as const).map((key) => (
                <div key={key}>
                  <Label htmlFor={key}>{key === "price_in" ? "Input" : "Output"} USD / 1M</Label>
                  <Input type="number" min={0} step="any" id={key} name={key} defaultValue={existing?.[key] ?? ""} placeholder="Automatic" />
                </div>
              ))}
            </div>
          </details>
          <FieldError message={reservedName ? '"default" is reserved for the shared provider.' : error} />
        </fieldset>
      </form>
    </Dialog>
  );
}

function Routing({ data }: { data: Profiles }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [overrides, setOverrides] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const changes = Object.fromEntries(Object.entries(overrides).filter(([task, value]) =>
    data.routes[task] && value !== (data.routes[task].configured ?? "") &&
    (!value || value === "default" || data.profiles.some((p) => p.name === value)),
  ));
  const dirty = Object.keys(changes).length > 0;
  const ordered = [...new Set([...Object.keys(tasks), ...Object.keys(data.routes)])].filter((task) => data.routes[task]);

  async function save() {
    setBusy(true);
    setError("");
    try {
      const updated = await api.put<Profiles>("/api/routes", changes);
      qc.setQueryData(profilesKey, updated);
      setOverrides({});
      toast.push("Routing saved.", "ok");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not save routing.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader className="flex-wrap">
        <div>
          <CardTitle>Server task routing</CardTitle>
          <p className="mt-1 text-xs text-[var(--text-secondary)]">
            Auto follows each task’s default tier. Effective models reflect saved routes.
          </p>
        </div>
        {data.can_edit && <div className="flex items-center gap-2">
          {dirty && <Button size="sm" disabled={busy} onClick={() => { setOverrides({}); setError(""); }}>Reset</Button>}
          <Button size="sm" variant="primary" disabled={!dirty || busy} onClick={save}>{busy ? "Saving…" : "Save routing"}</Button>
        </div>}
      </CardHeader>
      <CardBody>
        <FieldError message={error} />
        <div className="hidden grid-cols-[1.35fr_1fr_1fr] gap-5 pb-2 text-xs font-medium text-[var(--text-muted)] lg:grid">
          <span>Task · default tier</span><span>Route</span><span>Effective model</span>
        </div>
        {ordered.map((task) => {
          const r = data.routes[task];
          const [label, description, reserved] = tasks[task] ?? [task, ""];
          return (
            <div key={task} className="grid items-center gap-2 border-t border-[var(--line-subtle)] py-3 last:pb-0 lg:grid-cols-[1.35fr_1fr_1fr] lg:gap-5">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-1.5 text-sm font-medium">
                  <label htmlFor={`route-${task}`}>{label}</label>
                  <TierBadge tier={r.default_tier} />
                  {reserved && <Badge>reserved</Badge>}
                </div>
                <p className="mt-1 text-xs text-[var(--text-secondary)]">{description}</p>
              </div>
              <div className="min-w-0">
                <Select id={`route-${task}`} disabled={!data.can_edit || busy}
                  value={changes[task] ?? r.configured ?? ""}
                  onChange={(e) => setOverrides({ ...overrides, [task]: e.target.value })}>
                  <option value="">Auto ({r.default_tier})</option>
                  <option value="default">Shared default</option>
                  {data.profiles.filter((p) => p.name !== "default").map((p) =>
                    <option key={p.name} value={p.name}>{p.name} ({p.provider} / {p.model})</option>)}
                </Select>
              </div>
              <div className="min-w-0 text-xs text-[var(--text-secondary)] [overflow-wrap:anywhere]">
                <span className="lg:hidden">Effective model · </span>
                <strong className="font-semibold text-[var(--text-primary)]">{r.effective_profile || "default"}</strong>
                {" · "}{r.effective_provider} / {r.effective_model}
                {!r.effective_configured && <div className="mt-1"><Badge tone="warn">Key required</Badge></div>}
              </div>
            </div>
          );
        })}
      </CardBody>
    </Card>
  );
}

export function AiProfilesSection({ shared }: { shared: Shared }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [editor, setEditor] = useState<Editor | null>(null);
  const [deleting, setDeleting] = useState<Profile | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const { data, error: loadError } = useQuery({
    queryKey: profilesKey,
    queryFn: () => api.get<Profiles>(endpoint),
  });

  async function refresh() {
    await Promise.all([profilesKey, ["governance", "settings", "llm"]]
      .map((queryKey) => qc.invalidateQueries({ queryKey })));
  }

  async function remove() {
    if (!deleting) return;
    setBusy(true);
    try {
      await api.del(`${endpoint}/${encodeURIComponent(deleting.name)}`);
      await refresh();
      setDeleting(null);
      toast.push("Profile deleted.", "ok");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not delete profile.");
    } finally {
      setBusy(false);
    }
  }

  if (!data) return loadError ? <FieldError message={loadError.message} /> : <Skeleton className="h-24 w-full" />;
  const { profiles, can_edit } = data;
  const pinned = Object.keys(data.routes).filter((t) => data.routes[t].configured === deleting?.name);
  const fallbacks = profiles.filter((p) => p.fallback_profile === deleting?.name);
  return (
    <>
      <Card>
        <CardHeader className="flex-wrap">
          <div>
            <CardTitle>Model profiles</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-secondary)]">
              Server tasks use fast profiles for speed and lower cost, strong profiles for reasoning, and the shared provider when unassigned.
            </p>
          </div>
          {can_edit && <div className="flex flex-wrap gap-2">
            {(["fast", "strong"] as const).map((tier) => profiles.some((p) => p.name === tier) ? null : (
              <Button size="sm" key={tier} onClick={() => setEditor({ preset: tier })}>
                <Plus className="size-3.5" />Add {tier === "fast" ? "Fast" : "Strong"} profile
              </Button>
            ))}
            <Button size="sm" onClick={() => setEditor({})}><Plus className="size-3.5" />Add profile</Button>
          </div>}
        </CardHeader>
        <CardBody>
          {!profiles.length && <p className="text-sm text-[var(--text-secondary)]">All server tasks currently use the shared default provider.</p>}
          <div className="divide-y divide-[var(--line-subtle)]">
            {profiles.map((p) => (
              <div key={p.name} className="flex flex-wrap items-center gap-3 py-3 first:pt-0 last:pb-0">
                <div className="min-w-0 flex-1 basis-60 [overflow-wrap:anywhere]">
                  <div className="flex flex-wrap items-center gap-2 text-sm">
                    <strong>{p.name}</strong><TierBadge tier={p.tier} />
                    <span>{p.provider} / {p.model}</span>
                  </div>
                  {p.base_url && p.base_url !== shared.provider_defaults[p.provider].base_url &&
                    <p className="mt-1 text-xs text-[var(--text-muted)]">{p.base_url}</p>}
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <KeyBadge profile={p} />
                  {p.fallback_profile && <Badge>Fallback · {p.fallback_profile}</Badge>}
                </div>
                {can_edit && <div className="flex gap-1">
                  <Button size="sm" aria-label={`Edit ${p.name}`} onClick={() => setEditor({ existing: p })}>Edit</Button>
                  <Button size="sm" variant="ghost" aria-label={`Delete ${p.name}`} onClick={() => { setError(""); setDeleting(p); }}>Delete</Button>
                </div>}
              </div>
            ))}
          </div>
        </CardBody>
      </Card>
      <Routing data={data} />
      {can_edit && editor && <ProfileEditor shared={shared} profiles={profiles} editor={editor}
        close={() => setEditor(null)} onSaved={async () => {
          await refresh();
          setEditor(null);
          toast.push("Profile saved.", "ok");
        }} />}
      {can_edit && deleting && <ConfirmDialog open title={`Delete profile “${deleting.name}”?`}
        description="Tasks using this profile automatically may switch to a different model."
        onOpenChange={(open) => { if (!open && !busy) setDeleting(null); }} confirmLabel="Delete profile"
        busy={busy} onConfirm={remove}>
        {pinned.length > 0 && <div className="text-sm">
          <p>These pinned routes will revert to Auto:</p>
          <ul className="mt-2 list-disc pl-5">{pinned.map((t) => <li key={t}>{tasks[t]?.[0] ?? t}</li>)}</ul>
        </div>}
        {fallbacks.length > 0 && <p className="mt-2 text-sm">Fallback will be cleared for {fallbacks.map((p) => p.name).join(", ")}.</p>}
        <FieldError message={error} />
      </ConfirmDialog>}
    </>
  );
}
