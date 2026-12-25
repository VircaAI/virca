// SPDX-License-Identifier: AGPL-3.0-only

import { useMemo, useState } from "react";
import { Button } from "../../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle } from "../../../components/ui/Card";
import { Input, Label } from "../../../components/ui/Input";
import { useToast } from "../../../components/ui/Toast";
import data from "./approvalPolicyExamples.json";

export interface PolicyExample {
  id: string;
  theme: string;
  title: string;
  text: string;
  does: string;
  /** The facts the AI is given that this example relies on (checked by a server test). */
  facts: string[];
}

export const POLICY_EXAMPLES: PolicyExample[] = data.examples;

/** Examples to copy or insert into the Approval policy, grouped by theme, with a search box. */
export function PolicyExamples({ onInsert, canEdit }: { onInsert: (text: string, mode: "cursor" | "append") => void; canEdit: boolean }) {
  const toast = useToast();
  const [q, setQ] = useState("");
  const shown = useMemo(() => {
    const k = q.trim().toLowerCase();
    return POLICY_EXAMPLES.filter((e) => !k || `${e.theme} ${e.title} ${e.text} ${e.does}`.toLowerCase().includes(k));
  }, [q]);
  const themes = [...new Set(shown.map((e) => e.theme))];
  async function copy(text: string) {
    try {
      await navigator.clipboard.writeText(text);
      toast.push("Copied.", "ok");
    } catch {
      toast.push("Copy is not allowed here; select the text instead.", "error");
    }
  }
  return (
    <Card className="min-w-0" data-testid="policy-examples">
      <CardHeader>
        <div>
          <CardTitle>Policy examples</CardTitle>
          <p className="mt-1 mb-0 text-xs text-[var(--text-muted)]">
            The AI reads the policy line by line as the admins' rules. It decides only within its decide_max (the server
            refuses anything above it), quotes the line it relied on, and defers to a person when no line clearly covers a
            request. Each example below uses only facts the AI is given (the request time in the server's timezone, the
            requester and role, the target hosts with groups and tags, the item and its severity, recent runs and
            incidents). Copy one, or insert it into the editor; nothing is saved until you save the policy.
          </p>
        </div>
      </CardHeader>
      <CardBody className="space-y-3">
        <div>
          <Label htmlFor="pe-search">Search examples</Label>
          <Input id="pe-search" value={q} placeholder="weekend, prod, incident…" onChange={(e) => setQ(e.target.value)} />
        </div>
        {themes.map((t) => (
          <section key={t} className="space-y-2" aria-label={t}>
            <h3 className="section-title m-0">{t}</h3>
            {shown.filter((e) => e.theme === t).map((e) => (
              <div key={e.id} className="rounded border border-[var(--line-subtle)] p-2 text-xs space-y-1" data-testid={`example-${e.id}`}>
                <div className="font-semibold">{e.title}</div>
                <pre className="m-0 whitespace-pre-wrap font-mono text-[var(--text-primary)]">{e.text}</pre>
                <div className="text-[var(--text-muted)]">{e.does}</div>
                <div className="flex flex-wrap gap-1">
                  <Button size="sm" variant="ghost" onClick={() => void copy(e.text)}>Copy</Button>
                  {canEdit && (
                    <>
                      <Button size="sm" variant="ghost" onClick={() => onInsert(e.text, "cursor")}>Insert at cursor</Button>
                      <Button size="sm" variant="ghost" onClick={() => onInsert(e.text, "append")}>Append</Button>
                    </>
                  )}
                </div>
              </div>
            ))}
          </section>
        ))}
        {shown.length === 0 && <p className="m-0 text-xs text-[var(--text-muted)]">No example matches.</p>}
      </CardBody>
    </Card>
  );
}
