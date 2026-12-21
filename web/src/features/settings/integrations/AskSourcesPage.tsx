// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Copy, Plus, Webhook } from "lucide-react";
import { useMemo, useState } from "react";
import { api, appOriginPath } from "../../../api/client";
import type { MeResponse } from "../../../api/types";
import { Badge } from "../../../components/ui/Badge";
import { Button } from "../../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, Skeleton } from "../../../components/ui/Card";
import { ConfirmDialog, Dialog } from "../../../components/ui/Dialog";
import { FieldError, Input, Label, Select } from "../../../components/ui/Input";
import { useToast } from "../../../components/ui/Toast";
import { ago } from "../../../lib/format";
import { navigate } from "../../../router/hashRouter";

interface AskSource {
  name: string;
  owner: string;
  signed: boolean;
  created_by: string;
  created_ms: number;
  last_ms: number;
}

interface CreatedAskSource {
  name: string;
  token: string;
  url: string;
  secret: string;
}

interface UserSummary {
  username: string;
  disabled?: boolean;
}

function shellQuote(val: string): string {
  return `'${String(val).replace(/'/g, `'\\''`)}'`;
}

export function buildAskCurlExample(source: string, token: string, secret: string): string {
  const origin = appOriginPath();
  const url = `${origin}/api/hook/ask/${source}`;
  const lines = [
    `URL=${shellQuote(url)}`,
    `TOKEN=${shellQuote(token)}`,
    `BODY='{"text": "Check disk usage on the hosts and tell me which are over 80%. Read only.", "dedup_key": "disk-check"}'`,
  ];
  const headers = [`-H "Authorization: Bearer $TOKEN"`, `-H "Content-Type: application/json"`];
  if (secret) {
    lines.push(
      `SECRET=${shellQuote(secret)}`,
      `SIG="sha256=$(printf '%s' "$BODY" | openssl dgst -sha256 -hmac "$SECRET" | awk '{print $NF}')"`,
    );
    headers.push(`-H "X-Virca-Signature: $SIG"`);
  }
  lines.push(
    `RESP=$(curl -s -X POST "$URL" ${headers.join(" ")} -d "$BODY"); echo "$RESP"`,
    `# then, to see the status and the answer:`,
    `curl -s "${origin}$(echo "$RESP" | sed -n 's/.*"status_url":"\\([^"]*\\)".*/\\1/p')" -H "Authorization: Bearer $TOKEN"`,
  );
  return lines.join("\n");
}

export function AskSourcesPage({ me }: { me: MeResponse }) {
  const qc = useQueryClient();
  const toast = useToast();

  const [createOpen, setCreateOpen] = useState(false);
  const [name, setName] = useState("");
  const [owner, setOwner] = useState(me.username);
  const [secret, setSecret] = useState("");
  const [createBusy, setCreateBusy] = useState(false);
  const [createErr, setCreateErr] = useState<string | null>(null);

  const [created, setCreated] = useState<CreatedAskSource | null>(null);
  const [copiedToken, setCopiedToken] = useState(false);
  const [copiedExample, setCopiedExample] = useState(false);
  const [exampleConfig, setExampleConfig] = useState({
    source: "<source>",
    token: "<token>",
    secret: "",
  });

  const [revokeTarget, setRevokeTarget] = useState<string | null>(null);
  const [revokeBusy, setRevokeBusy] = useState(false);

  const sourcesQ = useQuery({
    queryKey: ["settings", "ask-sources"],
    queryFn: () => api.get<{ sources: AskSource[] }>("/api/ask-sources"),
  });

  const usersQ = useQuery({
    queryKey: ["settings", "ask-sources", "users"],
    queryFn: () =>
      api
        .get<UserSummary[] | { users: UserSummary[] }>("/api/users")
        .catch(() => [] as UserSummary[]),
  });

  const activeUsers = useMemo(() => {
    const raw = usersQ.data;
    const list = Array.isArray(raw) ? raw : (raw?.users ?? []);
    const active = list.filter((u) => !u.disabled).map((u) => u.username);
    if (active.length === 0 && me.username) return [me.username];
    return active;
  }, [usersQ.data, me.username]);

  const curlExample = useMemo(
    () => buildAskCurlExample(exampleConfig.source, exampleConfig.token, exampleConfig.secret),
    [exampleConfig],
  );

  function openCreateDialog() {
    setName("");
    setOwner(activeUsers[0] || me.username);
    setSecret("");
    setCreateErr(null);
    setCreateOpen(true);
  }

  async function handleCreate() {
    setCreateBusy(true);
    setCreateErr(null);
    try {
      const r = await api.post<{ name: string; token: string; url: string }>("/api/ask-sources", {
        name: name.trim(),
        owner: owner.trim(),
        secret: secret.trim(),
      });
      setCreated({
        name: r.name,
        token: r.token,
        url: r.url,
        secret: secret.trim(),
      });
      setCreateOpen(false);
      toast.push(`Created Ask webhook source ${r.name}.`, "ok");
      void qc.invalidateQueries({ queryKey: ["settings", "ask-sources"] });
    } catch (e) {
      setCreateErr(e instanceof Error ? e.message : "Failed to create source");
    } finally {
      setCreateBusy(false);
    }
  }

  async function handleConfirmRevoke() {
    if (!revokeTarget) return;
    setRevokeBusy(true);
    try {
      await api.post(`/api/ask-sources/${encodeURIComponent(revokeTarget)}/revoke`);
      toast.push(`Revoked source ${revokeTarget}.`, "ok");
      setRevokeTarget(null);
      void qc.invalidateQueries({ queryKey: ["settings", "ask-sources"] });
    } catch (e) {
      toast.push(e instanceof Error ? e.message : "Failed to revoke source", "error");
    } finally {
      setRevokeBusy(false);
    }
  }

  function copyText(text: string, which: "token" | "example") {
    if (navigator.clipboard) {
      void navigator.clipboard.writeText(text);
    }
    if (which === "token") {
      setCopiedToken(true);
      window.setTimeout(() => setCopiedToken(false), 1500);
    } else {
      setCopiedExample(true);
      window.setTimeout(() => setCopiedExample(false), 1500);
    }
  }

  if (sourcesQ.isLoading) {
    return (
      <Card>
        <CardBody className="space-y-3">
          <Skeleton className="h-8 w-44" />
          <Skeleton className="h-32 w-full" />
        </CardBody>
      </Card>
    );
  }

  if (sourcesQ.isError || !sourcesQ.data) {
    return (
      <Card>
        <CardBody>
          <FieldError
            message={
              sourcesQ.error instanceof Error
                ? sourcesQ.error.message
                : "Failed to load Ask webhook sources."
            }
          />
        </CardBody>
      </Card>
    );
  }

  const sources = sourcesQ.data.sources ?? [];

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <div className="flex items-start gap-2.5">
            <Webhook className="mt-0.5 h-4 w-4 text-[var(--accent)] shrink-0" />
            <div>
              <CardTitle>Webhook - Ask</CardTitle>
              <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
                External systems (ticket tools, portals, scripts) submit requests to{" "}
                <button
                  type="button"
                  onClick={() => navigate("ask")}
                  className="text-[var(--accent)] hover:underline cursor-pointer bg-transparent border-0 p-0"
                >
                  Ask
                </button>
                . Requests run with the source owner's permissions and cannot decide approvals.
                Monitoring alerts belong in{" "}
                <button
                  type="button"
                  onClick={() => navigate("settings/event")}
                  className="text-[var(--accent)] hover:underline cursor-pointer bg-transparent border-0 p-0"
                >
                  Webhook - Event
                </button>
                .
              </p>
            </div>
          </div>
          <Button variant="primary" size="sm" onClick={openCreateDialog}>
            <Plus className="h-3.5 w-3.5" />
            New source
          </Button>
        </CardHeader>

        <CardBody className="space-y-4">
          {created && (
            <div
              data-testid="ask-created-token-banner"
              className="rounded-lg border border-[var(--accent)] bg-[var(--accent-soft)]/30 p-3.5 space-y-2"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="text-xs font-semibold text-[var(--text-primary)]">
                  Token for <code className="font-mono">{created.name}</code> (shown only once)
                </div>
                <Button size="sm" variant="ghost" onClick={() => setCreated(null)}>
                  Dismiss
                </Button>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <pre className="m-0 flex-1 rounded-md border border-[var(--border-default)] bg-[var(--bg-surface)] px-2.5 py-1.5 font-mono text-xs break-all">
                  {created.token}
                </pre>
                <Button size="sm" variant="secondary" onClick={() => copyText(created.token, "token")}>
                  {copiedToken ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  {copiedToken ? "Copied" : "Copy"}
                </Button>
                <Button
                  size="sm"
                  variant="primary"
                  onClick={() => {
                    setExampleConfig({
                      source: created.name,
                      token: created.token,
                      secret: created.secret,
                    });
                    toast.push("Filled webhook curl example below.", "ok");
                  }}
                >
                  Fill in example
                </Button>
              </div>
              <div className="text-xs text-[var(--text-secondary)]">
                URL:{" "}
                <code className="font-mono">
                  {appOriginPath()}
                  {created.url}
                </code>
              </div>
            </div>
          )}

          <div className="overflow-x-auto">
            <table className="virca-table">
              <thead>
                <tr>
                  <th>Source</th>
                  <th>Owner</th>
                  <th>Signature</th>
                  <th>Last request</th>
                  <th className="text-right">Action</th>
                </tr>
              </thead>
              <tbody>
                {sources.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="text-xs text-[var(--text-muted)]">
                      No sources yet.
                    </td>
                  </tr>
                ) : (
                  sources.map((src) => (
                    <tr key={src.name}>
                      <td className="font-mono font-semibold">{src.name}</td>
                      <td>{src.owner}</td>
                      <td>
                        {src.signed ? (
                          <Badge tone="ok">HMAC</Badge>
                        ) : (
                          <Badge>token only</Badge>
                        )}
                      </td>
                      <td className="text-xs text-[var(--text-muted)]">
                        {src.last_ms ? ago(src.last_ms) : "never"}
                      </td>
                      <td className="text-right">
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() => setRevokeTarget(src.name)}
                        >
                          Revoke
                        </Button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </CardBody>
      </Card>

      <Card className="virca-form virca-prose">
        <CardHeader>
          <CardTitle>Sending a request</CardTitle>
          <Button size="sm" variant="secondary" onClick={() => copyText(curlExample, "example")}>
            {copiedExample ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
            {copiedExample ? "Copied" : "Copy"}
          </Button>
        </CardHeader>
        <CardBody className="virca-stack">
          <pre
            data-testid="ask-curl-example"
            className="m-0 rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)] p-3 font-mono text-xs whitespace-pre-wrap break-all"
          >
            {curlExample}
          </pre>
          <p className="m-0 text-xs text-[var(--text-muted)]">
            Response: <code className="font-mono">202 {"{id, duplicate, status_url}"}</code>. An open
            request with the same <code className="font-mono">dedup_key</code> increments its count
            instead of duplicating. With an HMAC secret, sign the body using{" "}
            <code className="font-mono">X-Virca-Signature: sha256=&lt;hex&gt;</code> (or{" "}
            <code className="font-mono">X-Hub-Signature-256</code>). Results are POSTed to{" "}
            <code className="font-mono">callback_url</code> when provided.
          </p>
        </CardBody>
      </Card>

      <Dialog
        open={createOpen}
        onOpenChange={(v) => {
          if (!v && !createBusy) setCreateOpen(false);
        }}
        title="New Ask webhook source"
        description="Generates a one-time vsrc_ bearer token scoped to the selected owner."
        footer={
          <>
            <Button variant="secondary" onClick={() => setCreateOpen(false)} disabled={createBusy}>
              Cancel
            </Button>
            <Button variant="primary" onClick={() => void handleCreate()} disabled={createBusy}>
              {createBusy ? "Creating..." : "Create"}
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <div>
            <Label htmlFor="ask-src-name">Source name</Label>
            <Input
              id="ask-src-name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="jira_portal"
              pattern="[a-z0-9_]+"
            />
            <p className="mt-1 text-[11px] text-[var(--text-muted)] m-0">
              1–64 characters of lowercase letters, digits, and underscores.
            </p>
          </div>
          <div>
            <Label htmlFor="ask-src-owner">Owner (requests act with this user's permissions)</Label>
            <Select id="ask-src-owner" value={owner} onChange={(e) => setOwner(e.target.value)}>
              {activeUsers.map((u) => (
                <option key={u} value={u}>
                  {u}
                </option>
              ))}
            </Select>
          </div>
          <div>
            <Label htmlFor="ask-src-secret">HMAC secret (optional)</Label>
            <Input
              id="ask-src-secret"
              type="password"
              autoComplete="off"
              value={secret}
              onChange={(e) => setSecret(e.target.value)}
              placeholder="Leave empty for token-only auth"
            />
          </div>
          <FieldError message={createErr} />
        </div>
      </Dialog>

      <ConfirmDialog
        open={Boolean(revokeTarget)}
        onOpenChange={(v) => {
          if (!v && !revokeBusy) setRevokeTarget(null);
        }}
        title={revokeTarget ? `Revoke source ${revokeTarget}?` : "Revoke source?"}
        description="Requests using this source's token will be refused immediately."
        confirmLabel="Revoke source"
        confirmVariant="danger"
        busy={revokeBusy}
        onConfirm={handleConfirmRevoke}
      />
    </div>
  );
}
