// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import { api } from "../../../api/client";
import type { MeResponse } from "../../../api/types";
import { Button } from "../../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle } from "../../../components/ui/Card";
import { FieldError } from "../../../components/ui/Input";
import { TabContent, Tabs } from "../../../components/ui/Tabs";
import { useToast } from "../../../components/ui/Toast";
import { navigate } from "../../../router/hashRouter";
import { ResponseDefaults, RuleSet } from "./IncidentRuleSet";

interface ProcessorStatus {
  processor: { enabled: boolean };
}

/** Turns the incident processor on or off. */
function ProcessorCard({ canEdit }: { canEdit: boolean }) {
  const qc = useQueryClient();
  const toast = useToast();
  const q = useQuery({ queryKey: ["settings", "incident-status"], queryFn: () => api.get<ProcessorStatus>("/api/incident-status") });
  const [on, setOn] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const stored = Boolean(q.data?.processor?.enabled);
  useEffect(() => setOn(stored), [stored]);

  async function save() {
    setBusy(true);
    setError(null);
    try {
      await api.put("/api/incident-processor", { enabled: on });
      toast.push("Incident processor saved.", "ok");
      void qc.invalidateQueries({ queryKey: ["settings", "incident-status"] });
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to save processor settings");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader>
        <div className="flex items-start gap-2.5">
          <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-[var(--accent)]" />
          <div>
            <CardTitle>Incident processor</CardTitle>
            <p className="m-0 mt-1 text-xs text-[var(--text-muted)]">
              Grouping rules make incidents from alerts (one rule, one incident name); response rules decide what happens to
              each incident. Book, flow and AI steps act as their Run-as token and are refused above its level; an ask goes
              to a person or VPILOT through the requester's approver chain.
            </p>
          </div>
        </div>
        <button type="button" onClick={() => navigate("incidents")}
          className="shrink-0 cursor-pointer border-0 bg-transparent p-0 text-xs text-[var(--accent)] hover:underline">
          Incidents →
        </button>
      </CardHeader>
      <CardBody className="space-y-2">
        <div className="virca-field-row">
          <label className="inline-flex cursor-pointer items-center gap-2 pb-1.5 text-xs font-medium text-[var(--text-primary)]">
            <input type="checkbox" aria-label="Processor enabled" disabled={!canEdit} checked={on} onChange={(e) => setOn(e.target.checked)} />
            Processor on
          </label>
          {canEdit && (
            <Button variant="primary" disabled={busy || on === stored} onClick={() => void save()}>
              {busy ? "Saving..." : "Save processor"}
            </Button>
          )}
        </div>
        <FieldError message={error} />
      </CardBody>
    </Card>
  );
}

/** Settings -> Incident rules: grouping rules and response rules, each an ordered list of records. */
export function IncidentRulesPage({ me }: { me: MeResponse }) {
  const [tab, setTab] = useState("grouping");
  return (
    <div className="space-y-4">
      <ProcessorCard canEdit={me.permissions.includes("incident.rules")} />
      <Tabs value={tab} onValueChange={setTab} items={[{ value: "grouping", label: "Grouping" }, { value: "responses", label: "Responses" }]}>
        <TabContent value="grouping" className="mt-3">
          <RuleSet kind="grouping" me={me} />
        </TabContent>
        <TabContent value="responses" className="mt-3 space-y-3">
          <RuleSet kind="responses" me={me} />
          <ResponseDefaults me={me} />
        </TabContent>
      </Tabs>
    </div>
  );
}
