// SPDX-License-Identifier: AGPL-3.0-only

import { useEffect, useRef, useState } from "react";
import { Button } from "../../components/ui/Button";
import { FieldError } from "../../components/ui/Input";
import { appUrl } from "../../api/client";

interface InviteDetails {
  username: string;
  slack_user?: string | null;
  invite_url?: string | null;
  invite_path?: string;
}
export interface IssuedInvite extends InviteDetails {
  dm_sent: boolean;
}
export interface Assignment extends InviteDetails {
  created: boolean;
  generated_password?: string;
  invite_dm_sent?: boolean;
}
export type OneTimeResult = IssuedInvite | Assignment;

export function InviteBanner({ result, dismiss }: { result: OneTimeResult; dismiss: () => void }) {
  const ref = useRef<HTMLDivElement>(null);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState("");
  const issued = "dm_sent" in result;
  const password = !issued && result.generated_password;
  const dm = issued ? result.dm_sent : result.invite_dm_sent;
  const value = password || result.invite_url || appUrl(result.invite_path ?? "");
  useEffect(() => {
    ref.current?.scrollIntoView?.({ behavior: "smooth", block: "nearest" });
  }, [result]);
  useEffect(() => {
    if (!copied) return;
    const timer = window.setTimeout(() => setCopied(false), 1500);
    return () => window.clearTimeout(timer);
  }, [copied]);
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setError("");
    } catch {
      setError("Clipboard unavailable. Select and copy the value above.");
    }
  }
  return (
    <div
      ref={ref}
      className="space-y-2 rounded-lg border border-[var(--ok-border)] bg-[var(--ok-soft)] p-3 text-[var(--ink-1)]"
    >
      <div className="flex justify-between gap-3 items-start">
        <div>
          {issued ? "Issued a 1-time password setup link for " : "Created "}
          <strong>{result.username}</strong>
          {!issued && result.slack_user && (
            <>
              {" "}
              and linked <code>{result.slack_user}</code>
            </>
          )}
          .{" "}
          {password ? (
            "Copy the initial password now. It will only appear once. Change it in Account → Change password."
          ) : (
            <>
              This link works once and expires in 24 hours.{" "}
              {dm
                ? "Queued for Slack DM."
                : "Share the link manually. For automatic Slack DMs, link the account and set Settings → Chat → Advanced → VIRCA address."}
            </>
          )}
        </div>
        <Button size="sm" variant="ghost" onClick={dismiss}>
          Dismiss
        </Button>
      </div>
      <div className="flex items-center gap-2 flex-wrap">
        <code className="select-all break-all rounded-md bg-[var(--bg-surface)] px-2 py-1">{value}</code>
        <Button size="sm" onClick={copy}>
          {copied ? "Copied" : password ? "Copy password" : "Copy link"}
        </Button>
      </div>
      <FieldError message={error} />
    </div>
  );
}
