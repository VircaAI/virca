// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Pencil, Plus, Trash2, Zap } from "lucide-react";
import { useState } from "react";
import { api } from "../../../api/client";
import { Badge } from "../../../components/ui/Badge";
import { Button } from "../../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, Skeleton } from "../../../components/ui/Card";
import { ConfirmDialog, Dialog } from "../../../components/ui/Dialog";
import { ErrorNotice } from "../../../components/ui/ErrorNotice";
import { FieldError, Input, Label } from "../../../components/ui/Input";
import { useToast } from "../../../components/ui/Toast";
import type { SettingsSubPageProps } from "../SettingsLayout";

interface RunnerStatus {
  ok: boolean;
  version?: string;
  running?: number;
  max_running?: number;
  ai_configured?: boolean;
  error?: string;
}

export interface Runner {
  name: string;
  addr: string;
  fingerprint: string;
  ca_path: string;
  secret_set: boolean;
  enabled: boolean;
  status: RunnerStatus | null;
}

export interface RunnersResponse {
  ai_enabled: boolean;
  runners: Runner[];
}

const KEY = ["settings", "ai-runners"];

function StatusCell({ s, enabled }: { s: RunnerStatus | null; enabled: boolean }) {
  if (!enabled) return <span className="text-[var(--text-muted)]">disabled</span>;
  if (!s) return <span className="text-[var(--text-muted)]">-</span>;
  if (!s.ok) return <span className="text-[var(--major-ink)] [overflow-wrap:anywhere]">unreachable: {s.error}</span>;
  return (
    <span className="inline-flex flex-wrap items-center gap-1.5">
      <Badge tone="ok">reachable</Badge>
      <span>v{s.version}</span>
      <span className="text-[var(--text-muted)]">
        {s.running}/{s.max_running} running{s.ai_configured === false ? " · no LLM key" : ""}
      </span>
    </span>
  );
}

function RunnerDialog({ open, onOpenChange, editing, onSaved }: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  editing: Runner | null;
  onSaved: (r: RunnersResponse) => void;
}) {
  const [name, setName] = useState(editing?.name ?? "");
  const [addr, setAddr] = useState(editing?.addr ?? "");
  const [fingerprint, setFingerprint] = useState(editing?.fingerprint ?? "");
  const [caPath, setCaPath] = useState(editing?.ca_path ?? "");
  const [secret, setSecret] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function save() {
    setBusy(true);
    setError("");
    try {
      const body: Record<string, unknown> = { addr: addr.trim(), fingerprint: fingerprint.trim(), ca_path: caPath.trim() };
      if (secret.trim()) body.secret = secret.trim();
      onSaved(await api.put<RunnersResponse>(`/api/ai/runners/${encodeURIComponent(name.trim())}`, body));
      onOpenChange(false);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title={editing ? `Edit ${editing.name}` : "Add AI runner"}
      maxWidth="max-w-lg"
      footer={
        <>
          <Button variant="secondary" onClick={() => onOpenChange(false)} disabled={busy}>Cancel</Button>
          <Button variant="primary" onClick={() => void save()} disabled={busy || !name.trim() || !addr.trim()}>
            {busy ? "Saving..." : "Save"}
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        {!editing && (
          <div>
            <Label htmlFor="runner-name">Name</Label>
            <Input id="runner-name" value={name} placeholder="a-z 0-9 - _" onChange={(e) => setName(e.target.value)} />
          </div>
        )}
        <div>
          <Label htmlFor="runner-addr">Address</Label>
          <Input id="runner-addr" value={addr} placeholder="10.0.0.5:7802 or https://ai.example.com:7802" onChange={(e) => setAddr(e.target.value)} />
        </div>
        <div>
          <Label htmlFor="runner-secret">Shared secret</Label>
          <Input
            id="runner-secret"
            type="password"
            autoComplete="new-password"
            value={secret}
            placeholder={editing?.secret_set ? "set (leave empty to keep it)" : "the runner's pilot.secret"}
            onChange={(e) => setSecret(e.target.value)}
          />
          <p className="mt-1 mb-0 text-xs text-[var(--text-muted)]">Sealed with VIRCA's key and never shown again.</p>
        </div>
        <div>
          <Label htmlFor="runner-fp">Pinned certificate (SHA-256)</Label>
          <Input id="runner-fp" className="font-mono" value={fingerprint} placeholder="empty: pinned on first contact" onChange={(e) => setFingerprint(e.target.value)} />
        </div>
        <div>
          <Label htmlFor="runner-ca">CA file (instead of a pinned certificate)</Label>
          <Input id="runner-ca" value={caPath} placeholder="/etc/virca/ai-ca.pem" onChange={(e) => setCaPath(e.target.value)} />
        </div>
        <FieldError message={error} />
      </div>
    </Dialog>
  );
}

/** Settings → AI runners: where VIRCA sends AI work, and the one AI switch. */
export function AiRunnersPage({ me }: SettingsSubPageProps) {
  const qc = useQueryClient();
  const toast = useToast();
  const q = useQuery({ queryKey: KEY, queryFn: () => api.get<RunnersResponse>("/api/ai/runners") });
  const [dialog, setDialog] = useState<{ editing: Runner | null } | null>(null);
  const [remove, setRemove] = useState<Runner | null>(null);
  const [confirmOff, setConfirmOff] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [tests, setTests] = useState<Record<string, RunnerStatus>>({});
  const canManage = me.permissions.includes("ai.runners.manage");

  async function run(fn: () => Promise<RunnersResponse | void>, done: string) {
    setBusy(true);
    setError("");
    try {
      const r = await fn();
      if (r) qc.setQueryData(KEY, r);
      toast.push(done, "ok");
      for (const queryKey of [["overview"], ["ask"]]) void qc.invalidateQueries({ queryKey });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  async function test(name: string) {
    try {
      const s = await api.post<RunnerStatus>(`/api/ai/runners/${encodeURIComponent(name)}/test`, {});
      setTests((t) => ({ ...t, [name]: s }));
    } catch (e) {
      setTests((t) => ({ ...t, [name]: { ok: false, error: e instanceof Error ? e.message : String(e) } }));
    }
  }

  if (q.error) return <ErrorNotice onRetry={() => void q.refetch()}>{q.error.message}</ErrorNotice>;
  if (!q.data) return <Skeleton className="h-64 w-full" />;
  const on = q.data.ai_enabled;
  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <div>
            <CardTitle>AI</CardTitle>
            <p className="mt-1 mb-0 text-xs text-[var(--text-muted)]">
              The one switch for all AI in VIRCA. Off: Ask requests, AI schedules, incident AI actions, AI chat, ai_ask in
              ActionBooks and ActionFlows and the editors' Ask AI are refused at once, without contacting any runner.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <Badge tone={on ? "ok" : "danger"}>{on ? "AI on" : "AI off"}</Badge>
            {canManage && (
              <Button
                variant={on ? "danger" : "primary"}
                disabled={busy}
                onClick={() => (on ? setConfirmOff(true) : void run(() => api.put("/api/ai/enabled", { enabled: true }).then(() => q.refetch().then(() => undefined)), "AI turned on."))}
              >
                {on ? "Turn AI off" : "Turn AI on"}
              </Button>
            )}
          </div>
        </CardHeader>
      </Card>
      <Card>
        <CardHeader>
          <div>
            <CardTitle>AI runners</CardTitle>
            <p className="mt-1 mb-0 text-xs text-[var(--text-muted)]">
              Where VIRCA sends AI work (VPILOT). Enabled runners take turns; a runner that is down or busy is skipped.
              Each one's VPILOT console is under the VPILOT console link.
            </p>
          </div>
          {canManage && (
            <Button size="sm" variant="primary" onClick={() => setDialog({ editing: null })}>
              <Plus className="h-3.5 w-3.5" /> Add runner
            </Button>
          )}
        </CardHeader>
        <CardBody className="p-0">
          <FieldError message={error} />
          {q.data.runners.length === 0 ? (
            <p className="m-4 text-xs text-[var(--text-muted)]">No AI runner. AI features are unavailable until one is added.</p>
          ) : (
            <div className="overflow-x-auto" role="region" aria-label="AI runners" tabIndex={0}>
              <table className="virca-table">
                <thead><tr><th>Name</th><th>Address</th><th>Trust</th><th>Secret</th><th>Enabled</th><th>Status</th><th /></tr></thead>
                <tbody>
                  {q.data.runners.map((r) => (
                    <tr key={r.name}>
                      <td className="font-mono text-xs">{r.name}</td>
                      <td className="font-mono text-xs">{r.addr}</td>
                      <td className="text-xs [overflow-wrap:anywhere]">
                        {r.ca_path ? <>CA {r.ca_path}</> : r.fingerprint ? <span className="font-mono" title={r.fingerprint}>pinned {r.fingerprint.slice(0, 16)}…</span> : <span className="text-[var(--text-muted)]">pinned on first contact</span>}
                      </td>
                      <td>{r.secret_set ? <Badge tone="ok">set</Badge> : <Badge tone="danger">not set</Badge>}</td>
                      <td>
                        <input
                          type="checkbox"
                          aria-label={`Enable ${r.name}`}
                          checked={r.enabled}
                          disabled={!canManage || busy}
                          onChange={(e) => void run(() => api.put<RunnersResponse>(`/api/ai/runners/${encodeURIComponent(r.name)}`, { addr: r.addr, enabled: e.target.checked }), e.target.checked ? `${r.name} enabled.` : `${r.name} disabled.`)}
                        />
                      </td>
                      <td className="text-xs"><StatusCell s={tests[r.name] ?? r.status} enabled={r.enabled || Boolean(tests[r.name])} /></td>
                      <td className="whitespace-nowrap text-right">
                        <Button size="sm" variant="ghost" onClick={() => void test(r.name)}><Zap className="h-3.5 w-3.5" /> Test</Button>
                        {canManage && (
                          <>
                            <Button size="sm" variant="ghost" onClick={() => setDialog({ editing: r })}><Pencil className="h-3.5 w-3.5" /> Edit</Button>
                            <Button size="sm" variant="ghost" onClick={() => setRemove(r)}><Trash2 className="h-3.5 w-3.5" /> Remove</Button>
                          </>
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
      {dialog && (
        <RunnerDialog
          key={dialog.editing?.name ?? "new"}
          open
          onOpenChange={(o) => !o && setDialog(null)}
          editing={dialog.editing}
          onSaved={(r) => {
            qc.setQueryData(KEY, r);
            toast.push("AI runner saved.", "ok");
            void q.refetch();
          }}
        />
      )}
      <ConfirmDialog
        open={remove !== null}
        onOpenChange={(o) => !o && setRemove(null)}
        title={`Remove ${remove?.name}?`}
        description="VIRCA stops sending AI work to it. Runs already going on it finish there."
        confirmLabel="Remove"
        confirmVariant="danger"
        busy={busy}
        onConfirm={() => {
          const r = remove;
          setRemove(null);
          if (r) void run(() => api.del<RunnersResponse>(`/api/ai/runners/${encodeURIComponent(r.name)}`), `${r.name} removed.`);
        }}
      />
      <ConfirmDialog
        open={confirmOff}
        onOpenChange={setConfirmOff}
        title="Turn AI off?"
        description="Every AI entry point is refused at once until AI is turned on again. A model call already running finishes; nothing new starts."
        confirmLabel="Turn AI off"
        confirmVariant="danger"
        busy={busy}
        onConfirm={() => {
          setConfirmOff(false);
          void run(() => api.put("/api/ai/enabled", { enabled: false }).then(() => q.refetch().then(() => undefined)), "AI turned off.");
        }}
      />
    </div>
  );
}
