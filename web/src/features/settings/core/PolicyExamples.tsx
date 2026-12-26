// SPDX-License-Identifier: AGPL-3.0-only

import { useMemo, useState } from "react";
import { Button } from "../../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle } from "../../../components/ui/Card";
import { Input, Label } from "../../../components/ui/Input";
import { useToast } from "../../../components/ui/Toast";
import data from "./approvalPolicyExamples.json";
import { asText, newId, summary, type AppliesWhen, type PolicyItem } from "./policyItems";

export interface PolicyExample {
  id: string;
  theme: string;
  title: string;
  /** Suggested conditions (only existing condition fields; checked by a server test). */
  applies_when: AppliesWhen;
  body: string;
  /** When this item is the right one, in one line. */
  use_when: string;
  /** The facts the AI is given that this example relies on (checked by a server test). */
  facts: string[];
}

export const POLICY_EXAMPLES: PolicyExample[] = data.templates as PolicyExample[];

export interface StarterSet {
  id: string;
  title: string;
  description: string;
  items: { id: string; title: string; applies_when: AppliesWhen; body: string }[];
}

/** Complete starter policies for a token with no items. */
export const STARTER_SETS: StarterSet[] = data.starter_sets as StarterSet[];

/** A new policy item from an example. */
export function itemFromExample(e: PolicyExample): PolicyItem {
  return { id: newId(), title: e.title, enabled: true, applies_when: structuredClone(e.applies_when), body: e.body };
}

/** Item templates (suggested conditions + body), grouped by theme, with a search box. */
export function PolicyExamples({ onAdd, canEdit }: { onAdd: (item: PolicyItem) => void; canEdit: boolean }) {
  const toast = useToast();
  const [q, setQ] = useState("");
  const shown = useMemo(() => {
    const k = q.trim().toLowerCase();
    return POLICY_EXAMPLES.filter((e) => !k || `${e.theme} ${e.title} ${e.body} ${e.use_when} ${summary(e.applies_when)}`.toLowerCase().includes(k));
  }, [q]);
  const themes = [...new Set(shown.map((e) => e.theme))];
  async function copy(e: PolicyExample) {
    try {
      await navigator.clipboard.writeText(asText([itemFromExample(e)]));
      toast.push("Copied.", "ok");
    } catch {
      toast.push("Copy is not allowed here; select the text instead.", "error");
    }
  }
  return (
    <Card className="min-w-0" data-testid="policy-examples">
      <CardHeader>
        <div>
          <CardTitle>Item templates</CardTitle>
          <p className="mt-1 mb-0 text-xs text-[var(--text-muted)]">
            Each template is a policy item: suggested conditions (when it applies) and a plain-language body. "Add as item"
            puts it at the end of the list for you to adjust; nothing is saved until you Save. Bodies use only facts the AI
            is given; conditions use only the fields the server checks.
          </p>
        </div>
      </CardHeader>
      <CardBody className="space-y-3">
        <div>
          <Label htmlFor="pe-search">Search templates</Label>
          <Input id="pe-search" value={q} placeholder="weekend, prod, restart…" onChange={(e) => setQ(e.target.value)} />
        </div>
        {themes.map((t) => (
          <section key={t} className="space-y-2" aria-label={t}>
            <h3 className="section-title m-0">{t}</h3>
            <div className="grid gap-2 md:grid-cols-2 xl:grid-cols-3">
              {shown.filter((e) => e.theme === t).map((e) => (
                <div key={e.id} className="rounded border border-[var(--line-subtle)] p-2 text-xs space-y-1" data-testid={`example-${e.id}`}>
                  <div className="font-semibold">{e.title}</div>
                  <div className="text-[var(--text-muted)]">When: {summary(e.applies_when)}</div>
                  <p className="m-0 text-[var(--text-primary)]">{e.body}</p>
                  <div className="text-[var(--text-muted)]">Use when: {e.use_when}</div>
                  <div className="flex flex-wrap gap-1">
                    <Button size="sm" variant="ghost" onClick={() => void copy(e)}>Copy</Button>
                    {canEdit && <Button size="sm" variant="ghost" onClick={() => onAdd(itemFromExample(e))}>Add as item</Button>}
                  </div>
                </div>
              ))}
            </div>
          </section>
        ))}
        {shown.length === 0 && <p className="m-0 text-xs text-[var(--text-muted)]">No template matches.</p>}
      </CardBody>
    </Card>
  );
}
