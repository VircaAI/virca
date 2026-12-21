// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { CHAT, CHANNEL_EVENTS, useDirectory, type ChatSettings, type ChatUpdate, type Mode } from "../../../api/chat";
import { api, appOriginPath } from "../../../api/client";
import type { MeResponse } from "../../../api/types";
import { Button, buttonClassName } from "../../../components/ui/Button";
import { Card, CardHeader, CardBody, CardTitle, Skeleton } from "../../../components/ui/Card";
import { ConfirmDialog } from "../../../components/ui/Dialog";
import { FieldError, Input, Label, Select } from "../../../components/ui/Input";
import { useToast } from "../../../components/ui/Toast";
import { ago } from "../../../lib/format";
import type { RolesResponse } from "../../users/ApproverDialog";
import { SlackLinks } from "../../users/SlackLinks";
import { SlackStatus, useSlackStatus } from "./SlackStatus";
import { SlackManifest } from "./SlackManifest";
import { SlackDeliveryErrors } from "./SlackDeliveryErrors";
import { SlackChannelPicker } from "./SlackChannelPicker";
import { SlackChannelRules } from "./SlackChannelRules";

const DEFAULT_API = "https://slack.com/api";
const secretFields = {
  bot_token: "Bot token (xoxb-)",
  app_token: "App-level token (xapp-)",
  signing_secret: "Signing secret",
};
type Secret = keyof typeof secretFields;

function Connection({
  settings: c,
  connected,
  busy,
  error,
  onSave,
}: {
  settings: ChatSettings;
  connected: boolean;
  busy: boolean;
  error: string;
  onSave: (body: ChatUpdate) => Promise<void>;
}) {
  const [mode, setMode] = useState<Mode>(c.mode || "socket");
  const [agent, setAgent] = useState(!!c.agent_view);
  const [url, setUrl] = useState(c.web_url || "");
  const [base, setBase] = useState(c.api_base || "");
  // Saving rules can change the inherited ceiling while this draft stays mounted.
  const loadedMax = c.app_home_decide_max || "major";
  const [editedMax, setEditedMax] = useState<string | null>(null);
  const max = editedMax ?? loadedMax;
  const [remove, setRemove] = useState(false);
  const [failure, setFailure] = useState("");
  const [secrets, setSecrets] = useState({ bot_token: "", app_token: "", signing_secret: "" });
  function secret(key: Secret) {
    const hint = c[(key + "_hint") as `${Secret}_hint`];
    return (
      <div>
        <Label htmlFor={key}>
          {secretFields[key]}
          {hint && " (leave empty to keep · …" + hint + ")"}
        </Label>
        <Input
          type="password"
          id={key}
          autoComplete="off"
          value={secrets[key]}
          onChange={(e) => setSecrets({ ...secrets, [key]: e.target.value })}
        />
      </div>
    );
  }
  async function submit(clear = false) {
    setRemove(false);
    setFailure("");
    try {
      if (clear) return await onSave({ remove_secrets: true });
      const web_url = url.trim().replace(/\/+$/, "");
      const api_base = base.trim();
      if (web_url && !/^https?:\/\//.test(web_url))
        throw new Error("VIRCA address must start with https:// or http://");
      if (api_base) {
        const u = new URL(api_base);
        if (
          u.protocol !== "https:" &&
          !(u.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname))
        )
          throw new Error("Use HTTPS for Slack API base. HTTP is allowed only for localhost.");
      }
      await onSave({
        mode,
        bot_token: secrets.bot_token.trim() || null,
        app_token: mode === "socket" ? secrets.app_token.trim() || null : null,
        signing_secret: mode === "http" ? secrets.signing_secret.trim() || null : null,
        web_url,
        api_base,
        agent_view: agent,
        ...(max !== loadedMax ? { app_home_decide_max: max } : {}),
      });
    } catch (e) {
      setFailure(e instanceof Error ? e.message : "Could not save connection");
    }
  }
  return (
    <fieldset disabled={busy} className="space-y-3 border-t border-[var(--line-default)] pt-4">
      <h3 className="section-title">Step 1 · Connect Slack</h3>
      <div>
        <Label htmlFor="chat-mode">Connection mode</Label>
        <Select
          id="chat-mode"
          value={mode}
          onChange={(e) => {
            setMode(e.target.value as Mode);
            setSecrets({ ...secrets, app_token: "", signing_secret: "" });
          }}
        >
          <option value="socket">Socket Mode (Recommended, no public URL needed)</option>
          <option value="http">HTTP Webhook (Requires public HTTPS URL)</option>
          <option value="off">Off</option>
        </Select>
      </div>
      {mode !== "off" && (
        <SlackManifest mode={mode} webUrl={url} agent={agent} onAgent={setAgent} connected={connected} />
      )}
      <div className="grid gap-3 md:grid-cols-2">
        {secret("bot_token")}
        {mode === "socket" ? secret("app_token") : mode === "http" ? secret("signing_secret") : null}
      </div>
      <div>
        <Label htmlFor="chat-max">App Home decision ceiling</Label>
        <Select
          id="chat-max"
          value={max}
          onChange={(e) => setEditedMax(e.target.value === loadedMax ? null : e.target.value)}
        >
          <option value="off">Off (read-only App Home)</option>
          {["minor", "warning", "major", "critical"].map((v) => (
            <option key={v}>{v}</option>
          ))}
        </Select>
      </div>
      <details open={!!c.web_url || (!!c.api_base && c.api_base !== DEFAULT_API)}>
        <summary className="cursor-pointer font-semibold text-[var(--ink-1)]">Advanced</summary>
        <div className="grid gap-3 md:grid-cols-2 mt-2">
          <div>
            <Label htmlFor="chat-web">VIRCA address</Label>
            <Input id="chat-web" value={url} onChange={(e) => setUrl(e.target.value)} placeholder={appOriginPath()} />
          </div>
          <div>
            <Label htmlFor="chat-base">Slack API base</Label>
            <Input id="chat-base" value={base} onChange={(e) => setBase(e.target.value)} placeholder={DEFAULT_API} />
          </div>
        </div>
      </details>
      <FieldError message={failure || error} />
      <div className="flex gap-2">
        <Button variant="primary" onClick={() => void submit()}>
          Save connection
        </Button>
        {(c.bot_token_hint || c.app_token_hint || c.signing_secret_hint) && (
          <Button variant="danger" onClick={() => setRemove(true)}>
            Remove secrets
          </Button>
        )}
      </div>
      <ConfirmDialog
        title="Remove Slack secrets?"
        description="This clears the bot token, app-level token, signing secret and cached workspace."
        confirmLabel="Remove secrets"
        open={remove}
        onOpenChange={setRemove}
        onConfirm={() => submit(true)}
      />
    </fieldset>
  );
}

function SlackSetup({
  settings: c,
  connRevision,
  rulesRevision,
  roles,
  connection,
  authError,
  busy,
  onSave,
}: {
  settings: ChatSettings;
  connRevision: number;
  rulesRevision: number;
  roles: string[];
  connection: ReturnType<typeof useSlackStatus>;
  authError: string;
  busy: boolean;
  onSave: (body: ChatUpdate) => Promise<void>;
}) {
  const client = useQueryClient();
  const directory = useDirectory("channels", !!c.bot_token_hint);
  const channels = directory.data?.channels ?? [];
  const [channel, setChannel] = useState("");
  const [sending, setSending] = useState(false);
  const [sentChannel, setSentChannel] = useState<string | null>(null);

  const [testError, setTestError] = useState("");
  async function send() {
    setSending(true);
    setTestError("");
    setSentChannel(null);
    try {
      const result = await api.post<{ sent: boolean }>(CHAT + "/test", { channel: channel.trim() });
      if (!result.sent) throw new Error("Slack did not accept the test message.");
      setSentChannel(channel.trim());
    } catch (e) {
      const message = e instanceof Error ? e.message : "Could not send test";
      setTestError(
        message +
          (message.includes("not_in_channel")
            ? " — In Slack, run /invite @virca in that channel, then try again."
            : ""),
      );
      void client.invalidateQueries({ queryKey: ["settings", "chat", "errors"] });
    } finally {
      setSending(false);
    }
  }
  return (
    <>
      <Card>
        <CardHeader>
          <div className="space-y-1">
            <CardTitle>Chat (Slack)</CardTitle>
            <p>Connect Slack, test a channel and route approval cards. Each person acts with their own VIRCA roles.</p>
          </div>
        </CardHeader>
        <CardBody className="space-y-4">
          <SlackStatus settings={c} connection={connection} tested={sentChannel !== null} />
          <Connection
            key={connRevision}
            settings={c}
            busy={busy}
            onSave={onSave}
            error={authError}
            connected={connection.status?.status === "connected" || (c.mode === "http" && c.configured)}
          />
        </CardBody>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>Step 2 · Invite @virca &amp; send a test message</CardTitle>
        </CardHeader>
        <CardBody className="space-y-3">
          <p>
            In Slack, run <code>/invite @virca</code> in each channel first. Private channels appear after the
            invitation.
          </p>
          <div className="grid gap-3 items-end md:grid-cols-[1.5fr_1fr_auto]">
            <SlackChannelPicker
              channels={channels}
              value={channel}
              onChange={(id) => {
                setChannel(id);
                setTestError("");
              }}
            />
            <Button variant="primary" onClick={send} disabled={c.mode === "off" || !c.configured || sending || busy}>
              Send test
            </Button>
          </div>
          <div className="flex items-center gap-2">
            <Button size="sm" disabled={!c.bot_token_hint || directory.loading} onClick={directory.refresh}>
              Refresh channels
            </Button>
            {directory.loading ? (
              "Loading channels…"
            ) : directory.error ? (
              <FieldError message={"Could not load channels: " + directory.error} />
            ) : (
              directory.data && (
                <span>
                  {channels.length} {channels.length === 1 ? "channel" : "channels"}
                  {directory.data.fetched_ms ? " · " + ago(directory.data.fetched_ms) : ""}
                </span>
              )
            )}
          </div>
          <FieldError message={testError} />
          {sentChannel === channel.trim() && (
            <p role="status" className="text-[var(--ok)]">
              Sent. Next: add a channel rule below (Step 3).
            </p>
          )}
        </CardBody>
      </Card>
      <SlackChannelRules
        key={rulesRevision}
        busy={busy}
        channels={channels}
        rules={c.rules || []}
        events={c.events?.length ? c.events : CHANNEL_EVENTS}
        roles={roles}
        onSave={(rules) => onSave({ rules })}
      />
    </>
  );
}

export function ChatSettingsPage({ me }: { me: MeResponse }) {
  const client = useQueryClient();
  const toast = useToast();
  const connection = useSlackStatus();
  const [connRevision, setConnRevision] = useState(0);
  const [rulesRevision, setRulesRevision] = useState(0);
  const [busy, setBusy] = useState(false);
  const [authError, setAuthError] = useState("");
  const chat = useQuery({ queryKey: ["settings", "chat"], queryFn: () => api.get<ChatSettings>(CHAT) });
  const roles = useQuery({ queryKey: ["governance", "roles"], queryFn: () => api.get<RolesResponse>("/api/roles") });
  async function save(body: ChatUpdate) {
    setBusy(true);
    setAuthError("");
    try {
      const response = await api.put<ChatSettings & { auth?: { ok: boolean; error?: string } }>(CHAT, body);
      // Settings are committed before Slack verifies the credentials. Never keep submitted secrets in the form.
      if (response.mode) client.setQueryData(["settings", "chat"], response);
      if ("rules" in body) setRulesRevision((n) => n + 1);
      else setConnRevision((n) => n + 1);
      if (response.auth?.ok === false) setAuthError(response.auth.error || "Slack authentication failed");
      else toast.push("Slack settings saved.", "ok");
      connection.refresh();
      await Promise.all([chat.refetch(), client.invalidateQueries({ queryKey: ["account", "chat-link"] })]);
    } finally {
      setBusy(false);
    }
  }
  if (!chat.data) return chat.isLoading ? <Skeleton className="h-48" /> : <FieldError message={chat.error?.message} />;
  return (
    <div className="space-y-4 text-[var(--ink-2)] accent-[var(--accent)]">
      <SlackSetup
        connRevision={connRevision}
        rulesRevision={rulesRevision}
        settings={chat.data}
        roles={roles.data?.roles?.map((r) => r.name) ?? []}
        connection={connection}
        authError={authError}
        busy={busy}
        onSave={save}
      />
      <Card>
        {me.permissions.includes("users.manage") ? (
          <>
            <CardHeader>
              <CardTitle>Step 4 · Link people</CardTitle>
              <a className={buttonClassName("primary", "sm")} href="#users/slack">
                Manage mapping &amp; requests →
              </a>
            </CardHeader>
            <CardBody className="space-y-3">
              <p>
                Map teammates to VIRCA users or have them run <code>/virca login</code> in Slack.
              </p>
              <SlackLinks compact />
            </CardBody>
          </>
        ) : (
          <CardBody>
            Ask a user administrator to link people in Users → Slack mapping, or run <code>/virca login</code> in Slack.
          </CardBody>
        )}
      </Card>
      <SlackDeliveryErrors />
    </div>
  );
}
