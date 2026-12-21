// SPDX-License-Identifier: AGPL-3.0-only

import { useEffect, useState } from "react";
import { CHAT, type ChatSettings, type ChatStatus } from "../../../api/chat";
import { api } from "../../../api/client";
import { Badge } from "../../../components/ui/Badge";
import { Button } from "../../../components/ui/Button";
import { FieldError } from "../../../components/ui/Input";
import { ago } from "../../../lib/format";

export function useSlackStatus() {
  const [status, setStatus] = useState<ChatStatus>();
  const [error, setError] = useState("");
  const [revision, setRevision] = useState(0);
  useEffect(() => {
    const abort = new AbortController();
    let timer: number | undefined;
    async function load(remaining: number) {
      try {
        const next = await api.get<ChatStatus>(CHAT + "/status", { signal: abort.signal });
        if (abort.signal.aborted) return;
        setStatus(next);
        setError("");
        if (
          remaining &&
          (next.status === "reconnecting" ||
            (next.mode === "socket" && next.configured && next.status === "disconnected"))
        )
          timer = window.setTimeout(() => void load(remaining - 1), 500);
      } catch (e) {
        if (!abort.signal.aborted) setError(e instanceof Error ? e.message : "Status unavailable");
      }
    }
    void load(12);
    return () => {
      abort.abort();
      window.clearTimeout(timer);
    };
  }, [revision]);
  return { status, error, refresh: () => setRevision((n) => n + 1) };
}

export function SlackStatus({
  settings: c,
  connection,
  tested,
}: {
  settings: ChatSettings;
  connection: ReturnType<typeof useSlackStatus>;
  tested: boolean;
}) {
  const { status: s, error, refresh } = connection;
  const off = !s?.mode || s.mode === "off";
  const connected = s?.status === "connected";
  const ready = connected || (c.mode === "http" && c.configured);
  const rules = !!c.rules?.length;
  const linked = c.links || 0;
  const done = [ready, ready && (tested || rules), rules, linked > 0];
  const meta = [
    c.bot_token_hint && "bot …" + c.bot_token_hint,
    c.app_token_hint && "app …" + c.app_token_hint,
    c.signing_secret_hint && "secret …" + c.signing_secret_hint,
    linked + (linked === 1 ? " linked person" : " linked people"),
    s?.last_ping_ms && s.last_ping_ms > 0 && "ping " + ago(s.last_ping_ms),
  ].filter(Boolean);
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap gap-2">
        {["1. Connect Slack", "2. Invite & test", "3. Channel rules", "4. Link people (" + linked + ")"].map(
          (label, i) => (
            <Badge key={i} tone={done[i] ? "ok" : "neutral"}>
              {done[i] && "✓ "}
              {label}
            </Badge>
          ),
        )}
      </div>
      <div className="flex flex-wrap gap-2 items-center">
        {off ? (
          <Badge>Off</Badge>
        ) : connected ? (
          <Badge tone="ok">
            Connected via {s.mode === "socket" ? "Socket Mode" : "HTTP"} · @{s.bot_name || s.bot_user_id || "virca"} ·{" "}
            {s.team_name || s.team_id || "Workspace"}
          </Badge>
        ) : s.status === "reconnecting" ? (
          <>
            <Badge tone="warn">Reconnecting</Badge>
            {s.last_error}
          </>
        ) : s.status === "error" ? (
          <span className="text-[var(--major-ink)] break-all">Error · {s.last_error || "connection failed"}</span>
        ) : (
          <Badge tone="warn">Not connected</Badge>
        )}
        <span className="text-[var(--ink-2)]">{meta.join(" · ")}</span>
        <Button size="sm" className="ml-auto" onClick={refresh}>
          Refresh
        </Button>
      </div>
      <FieldError message={error} />
    </div>
  );
}
