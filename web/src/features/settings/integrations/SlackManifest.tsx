// SPDX-License-Identifier: AGPL-3.0-only

import { useEffect, useState } from "react";
import { CHAT, type Mode } from "../../../api/chat";
import { api, appOriginPath } from "../../../api/client";
import { Button, buttonClassName } from "../../../components/ui/Button";
import { FieldError } from "../../../components/ui/Input";

interface Manifest {
  yaml: string;
  deep_link: string;
}
export function SlackManifest({
  mode,
  agent,
  webUrl,
  connected,
  onAgent,
}: {
  mode: Exclude<Mode, "off">;
  agent: boolean;
  webUrl: string;
  connected: boolean;
  onAgent: (value: boolean) => void;
}) {
  const origin = webUrl.trim().replace(/\/+$/, "") || appOriginPath();
  const [manifest, setManifest] = useState<Manifest>();
  const [error, setError] = useState("");
  const [copy, setCopy] = useState("");
  const params = new URLSearchParams({ mode, agent_view: agent ? "1" : "0", web_url: origin }).toString();
  useEffect(() => {
    const abort = new AbortController();
    setManifest(undefined);
    setError("");
    setCopy("");
    const timer = window.setTimeout(() => {
      api
        .get<Manifest>(CHAT + "/manifest?" + params, { signal: abort.signal })
        .then((result) => {
          if (!abort.signal.aborted) setManifest(result);
        })
        .catch((e) => {
          if (!abort.signal.aborted) setError(e.message);
        });
    }, 200);
    return () => {
      window.clearTimeout(timer);
      abort.abort();
    };
  }, [params]);
  useEffect(() => {
    if (copy !== "Copied") return;
    const timer = window.setTimeout(() => setCopy(""), 1500);
    return () => window.clearTimeout(timer);
  }, [copy]);
  async function copyYaml() {
    if (!manifest) return;
    try {
      await navigator.clipboard.writeText(manifest.yaml);
      setCopy("Copied");
    } catch {
      setCopy("Clipboard unavailable; copy from Preview manifest YAML.");
    }
  }
  return (
    <details open={!connected} className="rounded-lg border border-[var(--line-default)] bg-[var(--bg-surface-2)] p-3">
      <summary className="cursor-pointer font-semibold text-[var(--ink-1)]">Create Slack App &amp; copy tokens</summary>
      <div className="mt-3 space-y-3">
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={agent} onChange={(e) => onAgent(e.target.checked)} />
          Include Slack AI Agent View (paid Slack plans)
        </label>
        <div className="flex flex-wrap gap-2 items-center">
          {manifest?.deep_link && (
            <a
              className={buttonClassName("primary")}
              href={manifest.deep_link}
              target="_blank"
              rel="noopener noreferrer"
            >
              Create Slack App
            </a>
          )}
          <Button disabled={!manifest?.yaml} onClick={copyYaml}>
            {copy === "Copied" ? copy : "Copy YAML"}
          </Button>
          {copy && copy !== "Copied" && <span role="status">{copy}</span>}
        </div>
        <ol className="virca-prose list-decimal pl-5 space-y-1 leading-relaxed">
          <li>Click Create Slack App, choose your workspace, click Create, then Install to Workspace.</li>
          <li>Copy the Bot User OAuth Token (xoxb-…) from OAuth &amp; Permissions.</li>
          {mode === "socket" ? (
            <li>
              Open Basic Information → App-Level Tokens → Generate Token and Scopes. Add <code>connections:write</code>{" "}
              and copy the App-Level Token (xapp-…).
            </li>
          ) : (
            <>
              <li>
                Make these POST URLs reachable over public HTTPS.
                {["events", "interact", "command"].map((path) => (
                  <code key={path} className="block break-all">
                    {origin}/api/chat/slack/{path}
                  </code>
                ))}
              </li>
              <li>Copy the Signing Secret from Basic Information → App Credentials.</li>
            </>
          )}
          <li>Paste both values below and click Save connection.</li>
        </ol>
        <FieldError message={error} />
        <details>
          <summary className="cursor-pointer text-[var(--accent-ink)]">Preview manifest YAML</summary>
          <pre className="overflow-auto max-h-80 mt-2">{error || manifest?.yaml || "Loading…"}</pre>
        </details>
      </div>
    </details>
  );
}
