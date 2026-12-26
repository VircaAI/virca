// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "../../../api/client";
import { Badge } from "../../../components/ui/Badge";
import { Button } from "../../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle } from "../../../components/ui/Card";
import { FieldError, Input, Label, Select } from "../../../components/ui/Input";
import { RunBreakdownView, type Breakdown } from "../../decisions/RunBreakdown";
import { SEVERITIES, type PolicyItem } from "./policyItems";

interface TestResult {
  items: { n: number; id: string; title: string; applies: boolean; failed: string[] }[];
  breakdown?: Breakdown | null;
  outcome: string;
  ai?: { decision: string; reason: string; policy_quote: string; item: number; valid_item: boolean };
}

interface ApprovalRow {
  id: string;
  kind: string;
  name: string;
  version: number;
  severity: string;
  requester: string;
  status: string;
  created_ms: number;
}

const WEEKDAY_NAMES = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

/** Sample facts in the AI's shape from a few fields (no breakdown: function conditions see none). */
function sampleFacts(f: { rk: string; at: string; severity: string; requester: string; role: string; kind: string; name: string; hosts: string; tags: string; group: string; functions: string; fsev: string }) {
  const d = new Date(f.at || Date.now());
  const pad = (n: number) => String(n).padStart(2, "0");
  const local = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  const split = (s: string) => s.split(",").map((x) => x.trim()).filter(Boolean);
  const hosts = split(f.hosts);
  return {
    request_kind: f.rk,
    request_time: { local, weekday: WEEKDAY_NAMES[d.getDay()] },
    request: { severity: f.severity },
    requester: { name: f.requester, role: f.role },
    item: { kind: f.kind, name: f.name },
    targets: (hosts.length ? hosts : ["sample-host"]).map((h) => ({ hostname: h, group: f.group, tags: split(f.tags) })),
    breakdown: {
      functions: split(f.functions).map((name) => ({ name })),
      summary: { max_function_severity: f.fsev },
    },
  };
}

/** Test the (unsaved) items on a recent request or sample facts: which apply and why the others do not; optionally a dry-run AI decision. */
export function PolicyTestPanel({ token, items, dirty }: { token: string; items: PolicyItem[]; dirty: boolean }) {
  const recent = useQuery({
    queryKey: ["approvals", "recent-for-test"],
    queryFn: () => api.get<{ approvals: ApprovalRow[] }>("/api/approvals"),
  });
  const [mode, setMode] = useState<"request" | "sample">("request");
  const [id, setId] = useState("");
  const [f, setF] = useState({ rk: "run", at: "", severity: "warning", requester: "mcp:ai_op", role: "ai-operator", kind: "book", name: "", hosts: "", tags: "", group: "", functions: "", fsev: "normal" });
  const [res, setRes] = useState<TestResult | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState<"" | "test" | "ai">("");
  const rows = (recent.data?.approvals ?? []).slice(0, 50);

  async function run(ai: boolean) {
    setBusy(ai ? "ai" : "test");
    setError("");
    try {
      const body = mode === "request" ? { approval_id: id || rows[0]?.id || "", items, ai } : { facts: sampleFacts(f), items, ai };
      setRes(await api.post<TestResult>(`/api/ai-approver/tokens/${encodeURIComponent(token)}/test`, body));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy("");
    }
  }

  const field = (k: keyof typeof f, label: string, placeholder = "") => (
    <div>
      <Label htmlFor={`pt-${k}`}>{label}</Label>
      <Input id={`pt-${k}`} value={f[k]} placeholder={placeholder} onChange={(e) => setF({ ...f, [k]: e.target.value })} />
    </div>
  );

  return (
    <Card data-testid="policy-test">
      <CardHeader>
        <div>
          <CardTitle>Test the policy</CardTitle>
          <p className="mt-1 mb-0 text-xs text-[var(--text-muted)]">
            Uses the items as they are in the editor{dirty ? " (including unsaved changes)" : ""}. "Test" shows which items apply and
            why each other one does not, with no AI call. "Try with AI" runs the full decision as a dry run: nothing is approved
            or rejected, and the try is audited.
          </p>
        </div>
      </CardHeader>
      <CardBody className="space-y-3 text-xs">
        <div className="flex gap-1" role="radiogroup" aria-label="Test with">
          <Button size="sm" variant={mode === "request" ? "primary" : "secondary"} aria-pressed={mode === "request"} onClick={() => setMode("request")}>A recent request</Button>
          <Button size="sm" variant={mode === "sample" ? "primary" : "secondary"} aria-pressed={mode === "sample"} onClick={() => setMode("sample")}>Sample facts</Button>
        </div>
        {mode === "request" ? (
          <div>
            <Label htmlFor="pt-req">Request</Label>
            <Select id="pt-req" value={id} onChange={(e) => setId(e.target.value)}>
              {rows.length === 0 && <option value="">No requests yet</option>}
              {rows.map((a) => (
                <option key={a.id} value={a.id}>{a.kind} {a.name} v{a.version} · {a.severity} · {a.requester} · {a.status} · {a.id.slice(0, 8)}</option>
              ))}
            </Select>
          </div>
        ) : (
          <div className="grid gap-2 md:grid-cols-3">
            <div>
              <Label htmlFor="pt-rk">Request kind</Label>
              <Select id="pt-rk" value={f.rk} onChange={(e) => setF({ ...f, rk: e.target.value })}>
                <option value="run">Run approval</option><option value="review">Flow review</option>
              </Select>
            </div>
            <div>
              <Label htmlFor="pt-at">Request time (server time)</Label>
              <Input id="pt-at" type="datetime-local" value={f.at} onChange={(e) => setF({ ...f, at: e.target.value })} />
            </div>
            <div>
              <Label htmlFor="pt-sev">Severity</Label>
              <Select id="pt-sev" value={f.severity} onChange={(e) => setF({ ...f, severity: e.target.value })}>{SEVERITIES.map((s) => <option key={s}>{s}</option>)}</Select>
            </div>
            {field("requester", "Requester", "mcp:ai_op")}
            {field("role", "Requester role", "ai-operator")}
            {field("kind", "Item kind", "book")}
            {field("name", "Item name", "fix_disk")}
            {field("hosts", "Host names (comma)", "web-1, web-2")}
            {field("tags", "Host tags (comma)", "dev")}
            {field("group", "Host group", "web")}
            {field("functions", "Functions used (comma)", "disk_usage, service_restart")}
            <div>
              <Label htmlFor="pt-fsev">Max function severity</Label>
              <Select id="pt-fsev" value={f.fsev} onChange={(e) => setF({ ...f, fsev: e.target.value })}>{SEVERITIES.map((s) => <option key={s}>{s}</option>)}</Select>
            </div>
          </div>
        )}
        <div className="flex gap-2">
          <Button size="sm" disabled={busy !== ""} onClick={() => void run(false)}>{busy === "test" ? "Testing…" : "Test"}</Button>
          <Button size="sm" variant="secondary" disabled={busy !== ""} onClick={() => void run(true)}>{busy === "ai" ? "Asking…" : "Try with AI"}</Button>
        </div>
        <FieldError message={error} />
        {res && (
          <div className="space-y-3" data-testid="policy-test-result">
            <p className="m-0 font-semibold" data-testid="policy-test-outcome">{res.outcome}</p>
            <ol className="m-0 list-none space-y-1 p-0">
              {res.items.map((r) => (
                <li key={r.id} className="flex flex-wrap items-baseline gap-2">
                  <Badge tone={r.applies ? "ok" : "neutral"}>{r.applies ? "applies" : "skipped"}</Badge>
                  <span className="font-semibold">[{r.n}] {r.title}</span>
                  {!r.applies && <span className="text-[var(--text-muted)]">{r.failed.join("; ")}</span>}
                </li>
              ))}
            </ol>
            {res.ai && (
              <div className="rounded border border-[var(--line-default)] p-2" data-testid="policy-test-ai">
                <div><Badge tone={res.ai.decision === "approve" ? "ok" : res.ai.decision === "reject" ? "danger" : "warn"}>{res.ai.decision}</Badge>{" "}
                  {res.ai.item ? `[${res.ai.item}] ` : ""}{res.ai.policy_quote && <q>{res.ai.policy_quote}</q>}</div>
                <p className="m-0 mt-1">{res.ai.reason}</p>
                {!res.ai.valid_item && <p className="m-0 text-[var(--warn-ink)]">The AI named an item that does not apply: the real run would pass it on.</p>}
              </div>
            )}
            {mode === "request" && res.breakdown && (
              <div>
                <div className="mb-1 font-semibold">What this run does</div>
                <RunBreakdownView b={res.breakdown} />
              </div>
            )}
          </div>
        )}
      </CardBody>
    </Card>
  );
}
