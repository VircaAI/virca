// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery } from "@tanstack/react-query";
import { ExternalLink, FileText } from "lucide-react";
import { useState } from "react";
import { api, appPath } from "../../api/client";
import { PageLayout } from "../../components/layout/PageLayout";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { CardTitle, Skeleton } from "../../components/ui/Card";
import { Dialog } from "../../components/ui/Dialog";
import { FieldError } from "../../components/ui/Input";
import type { RoutePageProps } from "../../router/routes";

export interface AboutResponse {
  product: string;
  vserv: {
    version: string;
    platform: string;
  };
  vgent_versions: Record<string, number>;
  copyright: string;
  license: string;
  license_text: string;
  library_license: string;
  homepage: string;
  source: string;
  /** Source revision recorded at build time (VSERV_SOURCE_REV), null when none was recorded. */
  source_rev?: string | null;
  legal: string[];
}

export function AboutPage(_props: RoutePageProps) {
  const [viewingDoc, setViewingDoc] = useState<string | null>(null);

  const aboutQ = useQuery({
    queryKey: ["governance", "about"],
    queryFn: () => api.get<AboutResponse>("/api/about"),
  });

  const docQ = useQuery({
    queryKey: ["governance", "legal", viewingDoc],
    queryFn: () => api.getText(`/legal/${encodeURIComponent(viewingDoc!)}`),
    enabled: Boolean(viewingDoc),
  });

  if (aboutQ.isLoading) {
    return (
      <PageLayout archetype="docs" tocKey="about" className="virca-sections">
        <Skeleton className="h-8 w-48" />
        <Skeleton className="h-32 w-full" />
      </PageLayout>
    );
  }

  if (aboutQ.isError || !aboutQ.data) {
    return (
      <PageLayout archetype="docs" tocKey="about" className="virca-sections">
        <FieldError message={aboutQ.error instanceof Error ? aboutQ.error.message : "Failed to load about info."} />
      </PageLayout>
    );
  }

  const a = aboutQ.data;
  const vgentEntries = Object.entries(a.vgent_versions ?? {});

  return (
    <PageLayout archetype="docs" tocKey="about" className="virca-sections">
      <section className="virca-sections">
        <header className="flex flex-wrap items-center justify-between gap-3">
          <div className="grid gap-[var(--gap-caption)]">
            <CardTitle className="text-[length:var(--fs-page)]">{a.product}</CardTitle>
            <p className="text-xs text-[var(--text-muted)] m-0">
              Operations automation for hosts and AI tools
            </p>
          </div>
          <Badge tone="accent">{a.license}</Badge>
        </header>
        <div className="virca-sections">
          <table className="virca-table">
            <tbody>
              <tr>
                <td className="text-xs text-[var(--text-muted)] w-36">vserv</td>
                <td>
                  <code className="font-mono font-semibold text-[var(--text-primary)]">
                    {a.vserv.version}
                  </code>{" "}
                  <span className="text-xs text-[var(--text-muted)]">{a.vserv.platform}</span>
                </td>
              </tr>
              <tr>
                <td className="text-xs text-[var(--text-muted)]">vgent on hosts</td>
                <td>
                  {vgentEntries.length > 0 ? (
                    <div className="flex flex-wrap gap-1.5">
                      {vgentEntries.map(([ver, count]) => (
                        <Badge key={ver || "unknown"}>
                          {ver || "unknown"} × {count}
                        </Badge>
                      ))}
                    </div>
                  ) : (
                    <span className="text-xs text-[var(--text-muted)]">no hosts</span>
                  )}
                </td>
              </tr>
              <tr>
                <td className="text-xs text-[var(--text-muted)]">Copyright</td>
                <td>© 2026 Whatap Global Inc.</td>
              </tr>
              <tr>
                <td className="text-xs text-[var(--text-muted)]">License</td>
                <td>{a.license_text}</td>
              </tr>
              <tr>
                <td className="text-xs text-[var(--text-muted)]">Library</td>
                <td>
                  Function files, ActionBooks, and ActionFlows in{" "}
                  <code className="font-mono">library/</code>: {a.library_license}
                </td>
              </tr>
              <tr>
                <td className="text-xs text-[var(--text-muted)]">Source</td>
                <td>
                  <a
                    href={a.source}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 text-[var(--accent)] hover:underline"
                  >
                    {a.source}
                    <ExternalLink className="h-3 w-3" />
                  </a>
                  {a.source_rev ? (
                    <span className="text-xs ml-1.5 text-[var(--text-muted)]">
                      revision <code className="font-mono">{a.source_rev}</code>
                    </span>
                  ) : null}
                </td>
              </tr>
              <tr>
                <td className="text-xs text-[var(--text-muted)]">Website</td>
                <td>
                  <a
                    href={a.homepage}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 text-[var(--accent)] hover:underline"
                  >
                    {a.homepage}
                    <ExternalLink className="h-3 w-3" />
                  </a>
                </td>
              </tr>
            </tbody>
          </table>
          <p className="text-xs text-[var(--text-muted)] m-0">
            {a.copyright}. This program comes with ABSOLUTELY NO WARRANTY.
          </p>
        </div>
      </section>

      <section className="virca-sections border-t border-[var(--line-subtle)] pt-5">
        <CardTitle>Licensing</CardTitle>
        <div className="virca-stack text-xs text-[var(--text-secondary)] leading-relaxed">
          <p className="m-0">
            Running VIRCA unmodified, or modifying it for internal use (employees and contractors),
            needs no commercial license. A modified version reachable over a network must offer
            its Corresponding Source to its users (AGPL section 13).
          </p>
          <p className="m-0">
            Offering VIRCA to customers or other companies (OEM, hosting, resale) without meeting
            the AGPL source obligations (section 6 for binary copies, section 13 for modified
            network services) needs a commercial license. See COMMERCIAL.md.
          </p>
          <p className="m-0">
            Functions, ActionBooks, and ActionFlows you write are yours; library/ is Apache-2.0.
          </p>
        </div>
      </section>

      <section className="virca-sections border-t border-[var(--line-subtle)] pt-5">
        <CardTitle>Legal documents</CardTitle>
        <div className="space-y-2">
          {(a.legal ?? []).map((doc) => (
            <div
              key={doc}
              className="flex items-center justify-between gap-2 rounded-lg border border-[var(--border-default)] px-3 py-2"
            >
              <a
                href={appPath(`/legal/${encodeURIComponent(doc)}`)}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 font-mono text-xs text-[var(--accent)] hover:underline"
              >
                <FileText className="h-3.5 w-3.5" />
                {doc}
                <ExternalLink className="h-3 w-3" />
              </a>
              <Button size="sm" variant="ghost" onClick={() => setViewingDoc(doc)}>
                View
              </Button>
            </div>
          ))}
        </div>
      </section>

      <Dialog
        open={Boolean(viewingDoc)}
        onOpenChange={(v) => {
          if (!v) setViewingDoc(null);
        }}
        title={viewingDoc ?? "Legal document"}
        maxWidth="max-w-2xl"
        footer={
          viewingDoc ? (
            <a
              href={appPath(`/legal/${encodeURIComponent(viewingDoc)}`)}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-xs font-medium text-[var(--accent)] hover:underline"
            >
              Open raw text
              <ExternalLink className="h-3 w-3" />
            </a>
          ) : undefined
        }
      >
        {docQ.isLoading ? (
          <Skeleton className="h-48 w-full" />
        ) : docQ.isError ? (
          <FieldError
            message={docQ.error instanceof Error ? docQ.error.message : "Failed to load document."}
          />
        ) : (
          <pre className="m-0 rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)] p-3 font-mono text-[11px] whitespace-pre-wrap overflow-x-auto text-[var(--text-primary)]">
            {docQ.data}
          </pre>
        )}
      </Dialog>
    </PageLayout>
  );
}
