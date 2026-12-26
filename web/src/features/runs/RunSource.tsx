// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "../../api/client";
import { DiffView } from "../../components/common/DiffView";
import { LazyCodeEditor } from "../../components/editor/LazyCodeEditor";
import { Button } from "../../components/ui/Button";

interface ScriptVersion {
  version: number;
  sha256: string;
  content?: string;
}

interface ScriptDetail {
  item: ScriptVersion & { name: string };
  versions: ScriptVersion[];
}

/** The book or flow screen at exactly this version. */
export function sourceHref(kind: "book" | "flow", name: string, version: number): string {
  return `#${kind === "flow" ? "flows" : "books"}/${encodeURIComponent(name)}/${version}`;
}

/** "name vN" linking to that exact version. */
export function VersionLink({ kind, name, version, className }: { kind: "book" | "flow"; name: string; version: number; className?: string }) {
  return (
    <a className={className ?? "text-[var(--accent)] hover:underline"} href={sourceHref(kind, name, version)} title={`Open ${name} v${version}`}>
      {name} v{version}
    </a>
  );
}

/**
 * The exact source that ran (read-only), with a note and a diff when a newer version exists. A
 * version deleted since (or removed by retention) is said so.
 */
export function RunSource({ kind, name, version }: { kind: "book" | "flow"; name: string; version: number }) {
  const path = `/api/scripts/${kind}/${encodeURIComponent(name)}`;
  const q = useQuery({ queryKey: ["run-source", kind, name, version], queryFn: () => api.get<ScriptDetail>(`${path}?version=${version}`), retry: false });
  const latestVersion = q.data?.versions?.[0]?.version ?? version;
  const newer = latestVersion > version;
  const [showDiff, setShowDiff] = useState(false);
  const latest = useQuery({ queryKey: ["run-source", kind, name, "latest"], queryFn: () => api.get<ScriptDetail>(path), enabled: newer && showDiff });
  if (q.error) {
    return (
      <p className="m-0 text-xs text-[var(--text-muted)]" data-testid="run-source-missing">
        Source of {name} v{version} is no longer available (the version was deleted or removed by retention).
      </p>
    );
  }
  const item = q.data?.item;
  return (
    <details className="rounded border border-[var(--line-default)] p-2" data-testid="run-source">
      <summary className="cursor-pointer text-xs font-semibold">
        Source (v{version}{item ? ` · sha256:${item.sha256.slice(0, 12)}` : ""})
        {newer && <span className="ml-2 font-normal text-[var(--warn-ink)]" data-testid="run-source-newer">newer version exists (v{latestVersion})</span>}
      </summary>
      <div className="mt-2 space-y-2">
        {item ? (
          <LazyCodeEditor value={item.content ?? ""} language={kind === "book" ? "actionbook" : "actionflow"} readOnly minHeight="240px" ariaLabel={`${name} v${version} source`} />
        ) : (
          <p className="m-0 text-xs text-[var(--text-muted)]">Loading…</p>
        )}
        {newer && (
          <div className="space-y-1">
            <Button size="sm" variant="ghost" onClick={() => setShowDiff(!showDiff)}>
              {showDiff ? "Hide" : "Show"} changes v{version} → v{latestVersion}
            </Button>
            {showDiff && latest.data && (
              <DiffView oldText={item?.content ?? ""} newText={latest.data.item.content ?? ""} title={`v${version} → v${latestVersion}`} />
            )}
          </div>
        )}
      </div>
    </details>
  );
}
