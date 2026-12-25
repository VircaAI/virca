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
import { Switch } from "../../../components/ui/Switch";
import { useToast } from "../../../components/ui/Toast";
import type { SettingsSubPageProps } from "../SettingsLayout";

interface VpilotStatus {
  ok: boolean;
  version?: string;
  running?: number;
  max_running?: number;
  ai_configured?: boolean;
  error?: string;
}

export interface Vpilot {
  name: string;
  addr: string;
  fingerprint: string;
  ca_path: string;
  secret_set: boolean;
  enabled: boolean;
  status: VpilotStatus | null;
  /** Conversations kept on this VPILOT (chat threads, Asks, incident sessions). */
  sticky?: number;
}

export interface VpilotsResponse {
  ai_enabled: boolean;
  vpilots: Vpilot[];
}

const KEY = ["settings", "vpilots"];

export const VPILOT_OFF_TEXT =
  "Turning it off has the same effect as removing it: no new AI work goes to it, and its conversations move to another enabled VPILOT on their next message, with their context handed over. Its address, secret and pinned certificate are kept, so turning it on again needs nothing else.";

function StatusCell({ s, enabled }: { s: VpilotStatus | null; enabled: boolean }) {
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

function VpilotDialog({ open, onOpenChange, editing, onSaved }: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  editing: Vpilot | null;
  onSaved: (r: VpilotsResponse) => void;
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
      onSaved(await api.put<VpilotsResponse>(`/api/vpilots/${encodeURIComponent(name.trim())}`, body));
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
      title={editing ? `Edit ${editing.name}` : "Add VPILOT"}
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
            <Label htmlFor="vpilot-name">Name</Label>
            <Input id="vpilot-name" value={name} placeholder="a-z 0-9 - _" onChange={(e) => setName(e.target.value)} />
          </div>
        )}
        <div>
          <Label htmlFor="vpilot-addr">Address</Label>
          <Input id="vpilot-addr" value={addr} placeholder="10.0.0.5:7802 or https://ai.example.com:7802" onChange={(e) => setAddr(e.target.value)} />
        </div>
        <div>
          <Label htmlFor="vpilot-secret">Shared secret</Label>
          <Input
            id="vpilot-secret"
            type="password"
            autoComplete="new-password"
            value={secret}
            placeholder={editing?.secret_set ? "set (leave empty to keep it)" : "the VPILOT's pilot.secret"}
            onChange={(e) => setSecret(e.target.value)}
          />
          <p className="mt-1 mb-0 text-xs text-[var(--text-muted)]">Sealed with VIRCA's key and never shown again.</p>
        </div>
        <div>
          <Label htmlFor="vpilot-fp">Pinned certificate (SHA-256)</Label>
          <Input id="vpilot-fp" className="font-mono" value={fingerprint} placeholder="empty: pinned on first contact" onChange={(e) => setFingerprint(e.target.value)} />
        </div>
        <div>
          <Label htmlFor="vpilot-ca">CA file (instead of a pinned certificate)</Label>
          <Input id="vpilot-ca" value={caPath} placeholder="/etc/virca/ai-ca.pem" onChange={(e) => setCaPath(e.target.value)} />
        </div>
        <FieldError message={error} />
      </div>
    </Dialog>
  );
}

/** Settings → VPILOT instances: where VIRCA sends AI work, and the one AI switch. */
export function VpilotsPage({ me }: SettingsSubPageProps) {
  const qc = useQueryClient();
  const toast = useToast();
  const q = useQuery({ queryKey: KEY, queryFn: () => api.get<VpilotsResponse>("/api/vpilots") });
  const [dialog, setDialog] = useState<{ editing: Vpilot | null } | null>(null);
  const [remove, setRemove] = useState<Vpilot | null>(null);
  const [disable, setDisable] = useState<Vpilot | null>(null);
  const [confirmOff, setConfirmOff] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [tests, setTests] = useState<Record<string, VpilotStatus>>({});
  const canManage = me.permissions.includes("vpilot.manage");

  async function run(fn: () => Promise<VpilotsResponse | void>, done: string) {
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
  function setEnabled(r: Vpilot, enabled: boolean) {
    void run(
      () => api.put<VpilotsResponse>(`/api/vpilots/${encodeURIComponent(r.name)}`, { addr: r.addr, enabled }),
      enabled ? `${r.name} turned on.` : `${r.name} turned off.`,
    );
  }
  async function test(name: string) {
    try {
      const s = await api.post<VpilotStatus>(`/api/vpilots/${encodeURIComponent(name)}/test`, {});
      setTests((t) => ({ ...t, [name]: s }));
    } catch (e) {
      setTests((t) => ({ ...t, [name]: { ok: false, error: e instanceof Error ? e.message : String(e) } }));
    }
  }

  if (q.error) return <ErrorNotice onRetry={() => void q.refetch()}>{q.error.message}</ErrorNotice>;
  if (!q.data) return <Skeleton className="h-64 w-full" />;
  const on = q.data.ai_enabled;
  const enabledCount = q.data.vpilots.filter((v) => v.enabled).length;
  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <div>
            <CardTitle>AI (LLM)</CardTitle>
            <p className="mt-1 mb-0 text-xs text-[var(--text-muted)]">
              Turns off the LLM calls VIRCA makes itself through a VPILOT: Ask requests, AI schedules, incident AI actions,
              AI chat, ai_ask in ActionBooks and ActionFlows, and the editors' Ask AI. None of them contacts a VPILOT while it
              is off.
            </p>
            <p className="mt-1.5 mb-0 text-xs text-[var(--text-muted)]">
              MCP stays on: AI clients with an MCP token (for example Claude Desktop) keep working under their token's role.
              Revoke or disable tokens on the <a className="font-medium underline" href="#mcp">MCP</a> page to stop them.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <Badge tone={on ? "ok" : "danger"}>{on ? "AI (LLM) on" : "AI (LLM) off"}</Badge>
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
            <CardTitle>VPILOT instances</CardTitle>
            <p className="mt-1 mb-0 text-xs text-[var(--text-muted)]">
              Where VIRCA sends AI work. New conversations go to the enabled VPILOTs in turn (one that is down or busy
              is skipped); a conversation then stays on its VPILOT (sticky sessions) and moves only when that one is
              gone. Each one's VPILOT console is under the VPILOT console link.
            </p>
            <p className="mt-1.5 mb-0 text-xs text-[var(--text-muted)]">{VPILOT_OFF_TEXT}</p>
          </div>
          {canManage && (
            <Button size="sm" variant="primary" onClick={() => setDialog({ editing: null })}>
              <Plus className="h-3.5 w-3.5" /> Add VPILOT
            </Button>
          )}
        </CardHeader>
        <CardBody className="p-0">
          <FieldError message={error} />
          {q.data.vpilots.length === 0 ? (
            <p className="m-4 text-xs text-[var(--text-muted)]">No VPILOT. AI features are unavailable until one is added.</p>
          ) : (
            <div className="overflow-x-auto" role="region" aria-label="VPILOT instances" tabIndex={0}>
              <table className="virca-table">
                <thead><tr><th>Name</th><th>Address</th><th>Trust</th><th>Secret</th><th>Enabled</th><th>Status</th><th title="Conversations that always go to this VPILOT: chat threads, Asks and incident AI sessions">Sticky sessions</th><th /></tr></thead>
                <tbody>
                  {q.data.vpilots.map((r) => (
                    <tr key={r.name}>
                      <td className="font-mono text-xs">{r.name}</td>
                      <td className="font-mono text-xs">{r.addr}</td>
                      <td className="text-xs [overflow-wrap:anywhere]">
                        {r.ca_path ? <>CA {r.ca_path}</> : r.fingerprint ? <span className="font-mono" title={r.fingerprint}>pinned {r.fingerprint.slice(0, 16)}…</span> : <span className="text-[var(--text-muted)]">pinned on first contact</span>}
                      </td>
                      <td>{r.secret_set ? <Badge tone="ok">set</Badge> : <Badge tone="danger">not set</Badge>}</td>
                      <td>
                        <Switch
                          label={`${r.name} enabled`}
                          checked={r.enabled}
                          disabled={!canManage || busy}
                          onChange={(next) => (next ? setEnabled(r, true) : setDisable(r))}
                        />
                      </td>
                      <td className="text-xs"><StatusCell s={tests[r.name] ?? r.status} enabled={r.enabled || Boolean(tests[r.name])} /></td>
                      <td className="text-xs" data-testid={`sticky-${r.name}`}>{r.sticky ?? 0}</td>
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
        <VpilotDialog
          key={dialog.editing?.name ?? "new"}
          open
          onOpenChange={(o) => !o && setDialog(null)}
          editing={dialog.editing}
          onSaved={(r) => {
            qc.setQueryData(KEY, r);
            toast.push("VPILOT saved.", "ok");
            void q.refetch();
          }}
        />
      )}
      <ConfirmDialog
        open={disable !== null}
        onOpenChange={(o) => !o && setDisable(null)}
        title={`Turn ${disable?.name} off?`}
        description={[
          VPILOT_OFF_TEXT,
          disable && (disable.sticky ?? 0) > 0 ? `${disable.sticky} conversations are kept on it now.` : "",
          disable && enabledCount <= 1 ? "It is the last enabled VPILOT: AI work has nowhere to go until one is turned on." : "",
        ].filter(Boolean).join(" ")}
        confirmLabel="Turn off"
        confirmVariant="danger"
        busy={busy}
        onConfirm={() => {
          const r = disable;
          setDisable(null);
          if (r) setEnabled(r, false);
        }}
      />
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
          if (r) void run(() => api.del<VpilotsResponse>(`/api/vpilots/${encodeURIComponent(r.name)}`), `${r.name} removed.`);
        }}
      />
      <ConfirmDialog
        open={confirmOff}
        onOpenChange={setConfirmOff}
        title="Turn AI off?"
        description="The LLM calls VIRCA makes itself (Ask, AI schedules, incident AI, AI chat, ai_ask, Ask AI) are refused until AI is turned on again. A model call already running finishes. MCP stays on for AI clients with a token."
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
