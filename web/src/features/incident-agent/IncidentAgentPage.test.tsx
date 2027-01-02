// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { MeResponse } from "../../api/types";
import { ToastProvider } from "../../components/ui/Toast";
import { parseHash } from "../../router/hashRouter";
import {
  AgentPlanPanel,
  FormationPanel,
  IncidentAgentPage,
  type AgentPlan,
  type AgentSummary,
  type Formation,
} from "./IncidentAgentPage";

const me = (permissions: string[]): MeResponse => ({
  username: "ada", role: "admin", roles: ["admin"], permissions, level: "critical", csrf: "c", welcome_seen: true, vgent_port: 7800,
});

const summary: AgentSummary = {
  strategies: [
    { stage: "correlate", name: "fixed_key", version: 1, mode: "shadow", harness: {}, route: "", tool_profile: "", tools: [] },
    { stage: "form", name: "fixed_key_open", version: 1, mode: "active", harness: {}, route: "", tool_profile: "", tools: [] },
    {
      stage: "form", name: "llm_form", version: 1, mode: "shadow",
      harness: { prompt_id: "incident_form", prompt_version: 1, task_overlay_version: 0, prompt_sha256: "fedcba9876543210" },
      route: "incident_triage", tool_profile: "incident_form_shadow", tools: ["decide_incident"],
    },
    {
      stage: "plan", name: "llm_plan", version: 1, mode: "shadow",
      harness: { prompt_id: "incident_respond", prompt_version: 1, task_overlay_version: 0, prompt_sha256: "abcdef0123456789" },
      route: "incident_respond", tool_profile: "incident_respond_shadow", tools: ["get_incident", "set_incident_plan"],
    },
  ],
  shadow: true, run_as: "agent-op", max_per_day: 50, form_max_per_day: 200, today: 3, form_today: 7, can_manage: true, period_hours: 168,
  counts: { incidents: 4, runs: 3, skipped: 1, failed: 0, plans: 3, planned_incidents: 3, compared: 2, exact: 1, both_empty: 0, exact_rate: 0.5, jaccard_avg: 0.75 },
  formation: { runs: 7, skipped: 0, failed: 1, clusters: 6, open: 2, merge: 3, dismiss: 1, compared: 4, exact: 3, exact_rate: 0.75 },
  retro: { runs: 2, failed: 0 },
  memory: { cases: 9, cases_period: 4, verified: 3, playbooks: 2, feedback: { rating: 1, reopen: 2, approval: 0 } },
  trend: [
    { day: "2027-01-01", scored: 2, score_avg: 4, plan_sha256: "a" },
    { day: "2027-01-02", scored: 1, score_avg: -3, plan_sha256: "b", harness_changed: true },
  ],
  weights: [{ signal: "verified", weight: 3 }, { signal: "reopened", weight: -4 }],
};

const plan: AgentPlan = {
  id: 1, incident_id: 42, version: 2, mode: "shadow", hypothesis: "Old logs fill /var on web-1.",
  steps: [{ kind: "book", name: "disk-clean", host: "web-1", purpose: "free space", verify: "/var below 80%" }],
  created_ms: 1, trace_run_id: "agt_42_1", trace_ref: "incident:42", prompt_id: "incident_respond", prompt_version: 1, prompt_sha256: "abcdef0123456789",
  incident: { title: "Disk full", max_severity: "critical", state: "open" }, agreement: { exact: true, jaccard: 1 },
};

const formation = (id: number, priority: number, decision: Formation["decision"], title: string, active: string): Formation => ({
  id, cluster_key: `g|web-${id}@1`, fingerprints: ["s|a"], decision, target_incident: decision === "merge" ? 41 : 0, title, priority,
  reason: `reason ${id}`, created_ms: 1, trace_run_id: `agtf_${id}`, trace_ref: `form:g|web-${id}@1`, prompt_id: "incident_form",
  prompt_version: 1, prompt_sha256: "fedcba9876543210", agreement: { exact: active === (decision === "merge" ? "merge_into:41" : decision), jaccard: 0, active },
});

function mount(s: AgentSummary = summary) {
  const fetch = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input);
    if (init?.method === "PUT") return Response.json({ shadow: false, run_as: "agent-op", max_per_day: 50 });
    if (init?.method === "POST" && url === "/api/incidents/42/agent-feedback") return Response.json({ recorded: true });
    if (url.startsWith("/api/incident-agent/summary")) return Response.json(s);
    if (url.startsWith("/api/incident-agent/feed")) {
      return Response.json({
        plans: [plan],
        formations: [formation(5, 1, "open", "Disk full on web-5", "open"), formation(6, 3, "merge", "More disk", "open"), { ...formation(7, 4, "dismiss", "Older view", "open"), latest: false, agreement: null }],
        runs: [],
      });
    }
    if (url === "/api/incidents/42/agent-plan") {
      return Response.json({
        plans: [plan], agreement: { plan_version: 2, planned: ["book:disk-clean"], actual: ["book:disk-clean"], exact: true, jaccard: 1, both_empty: false },
        last_run: null, formations: [formation(5, 1, "open", "Disk full on web-5", "open")],
        case: { hypothesis: "logs", actions: [{ kind: "book", name: "disk-clean", host: "web-1" }], outcome: "recovered", verified: true, summary: "Old logs were cleaned.", lessons: "Clean logs first.", updated_ms: 1 },
        feedback: [{ kind: "rating", value: "plan:good", note: "right call", by: "kim", created_ms: 1 }, { kind: "reopen", value: "reopened", note: "", by: "lee", created_ms: 1 }],
      });
    }
    if (url === "/api/incidents/43/agent-plan") return Response.json({ plans: [], agreement: null, last_run: null, formations: [] });
    if (url === "/api/incidents/44/agent-stop") return Response.json({ stopped: 1 });
    if (url === "/api/ai/harness/evolution") return Response.json({ bundles: [], proposals: [], timeline: [], can_approve: false, can_manage: false, max_diff_bytes: 1500 });
    if (url === "/api/incident-agent/playbooks") {
      return Response.json({
        playbooks: [
          { id: 1, kind: "book", name: "disk-clean", signature: "DiskFull", success_count: 3, fail_count: 0, state: "validated", can_confirm: true, confirmed_by: "", state_note: "it validates" },
          { id: 2, kind: "book", name: "restart", signature: "Down", success_count: 1, fail_count: 1, state: "retired", can_confirm: false, confirmed_by: "", state_note: "failed" },
        ],
        trust_successes: 3,
        can_confirm: true,
      });
    }
    if (url === "/api/incident-agent/playbooks/1/confirm") return Response.json({ done: "confirm" });
    if (url === "/api/incidents/44/agent-plan") {
      return Response.json({
        plans: [{ ...plan, incident_id: 44, mode: "active", steps: [
          { kind: "check", name: "disk-usage", host: "web-1", judgment: { verdict: "auto", reason: "a read-only check within the Run-as level" }, status: "started" },
          { kind: "book", name: "disk-clean", host: "web-1", judgment: { verdict: "approval", reason: "only trusted playbooks run without a person" }, ask: 12 },
          { kind: "book", name: "reboot", host: "web-1", judgment: { verdict: "forbidden", reason: "plan scope verify_only" } },
        ] }],
        agreement: null, last_run: { status: "running", note: "", created_ms: 1 }, formations: [],
      });
    }
    return Response.json({}, { status: 404 });
  });
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return { fetch, qc };
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("Incident agent page", () => {
  it("shows the strategies, shadow state, formation and plan counts, and both feeds", async () => {
    const { fetch, qc } = mount();
    render(<QueryClientProvider client={qc}><ToastProvider><IncidentAgentPage me={me(["incident.view", "incident.processor", "pilot.view"])} route={parseHash("#incident-agent")} /></ToastProvider></QueryClientProvider>);
    expect(await screen.findByText("Old logs fill /var on web-1.")).toBeInTheDocument();
    expect(screen.getByText("Plans today: 3 / 50")).toBeInTheDocument();
    expect(screen.getByText("Formation today: 7 / 200")).toBeInTheDocument();
    expect(screen.getByText("llm_form v1")).toBeInTheDocument();
    expect(screen.getByText("fixed_key_open v1")).toBeInTheDocument();
    expect(screen.getByText("fedcba9876543210")).toBeInTheDocument();
    expect(screen.getByText("Would merge").nextSibling).toHaveTextContent("3");
    expect(screen.getByText("Cases").nextSibling).toHaveTextContent("9");
    expect(screen.getByText("rating 1 · reopen 2")).toBeInTheDocument();
    expect(screen.getByRole("img", { name: "outcome score per day" })).toBeInTheDocument();
    expect(screen.getByText("▼ harness")).toBeInTheDocument();
    expect(screen.getByText(/verified \+3 · reopened -4/)).toBeInTheDocument();
    fireEvent.click(await screen.findByRole("button", { name: "Confirm as trusted" }));
    await waitFor(() => expect(fetch.mock.calls.some((c) => String(c[0]) === "/api/incident-agent/playbooks/1/confirm")).toBe(true));
    expect(screen.getAllByRole("button", { name: "Retire" })).toHaveLength(1);
    expect(screen.getAllByText("75%").length).toBeGreaterThan(0);
    // Formation decisions in priority order, with how the fixed key compares.
    const titles = screen.getAllByText(/Disk full on web-5|More disk/).map((e) => e.textContent);
    expect(titles).toEqual(["Disk full on web-5", "More disk"]);
    expect(screen.getByText("P1")).toBeInTheDocument();
    expect(screen.getByText("merge into #41")).toBeInTheDocument();
    expect(screen.getByText("fixed key: open")).toBeInTheDocument();
    expect(screen.getByText("superseded")).toBeInTheDocument();
    expect(screen.getByText("deterministic, no model")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /#42 Disk full/ })).toHaveAttribute("href", "#incidents/42");
    expect(screen.getAllByRole("link", { name: "Trace" })[0].getAttribute("href")).toContain("#traces?ref=form%3Ag%7Cweb-5%401");
    fireEvent.click(screen.getByRole("button", { name: "Turn shadow off" }));
    await waitFor(() => {
      const put = fetch.mock.calls.find((c) => (c[1] as RequestInit | undefined)?.method === "PUT");
      expect(put && String(put[0])).toBe("/api/incident-agent/settings");
      expect(JSON.parse(String((put![1] as RequestInit).body))).toMatchObject({ shadow: false, form_max_per_day: 200 });
      expect(JSON.parse(String((put![1] as RequestInit).body))).not.toHaveProperty("run_as");
    });
  });

  it("hides the settings without incident.processor and the trace link without pilot.view", async () => {
    const { qc } = mount({ ...summary, can_manage: false });
    render(<QueryClientProvider client={qc}><ToastProvider><IncidentAgentPage me={me(["incident.view"])} route={parseHash("#incident-agent")} /></ToastProvider></QueryClientProvider>);
    await screen.findByText("Old logs fill /var on web-1.");
    expect(screen.queryByRole("button", { name: /Turn shadow/ })).toBeNull();
    expect(screen.queryByRole("link", { name: "Trace" })).toBeNull();
  });

  it("needs incident.view", () => {
    const { qc } = mount();
    render(<QueryClientProvider client={qc}><ToastProvider><IncidentAgentPage me={me([])} route={parseHash("#incident-agent")} /></ToastProvider></QueryClientProvider>);
    expect(screen.getByText("Access denied")).toBeInTheDocument();
  });
});

describe("Incident detail panels", () => {
  it("shows the latest shadow plan and its step judgments", async () => {
    const { fetch, qc } = mount();
    render(<QueryClientProvider client={qc}><AgentPlanPanel incidentId={42} permissions={["incident.view"]} /></QueryClientProvider>);
    expect(await screen.findByText("Agent plan (shadow)")).toBeInTheDocument();
    expect(screen.getByText("book disk-clean on web-1")).toBeInTheDocument();
    expect(screen.getByText("matches the fixed key")).toBeInTheDocument();
    expect(screen.getByText(/rules ran: book:disk-clean/)).toBeInTheDocument();
    expect(screen.getByText("Case (retrospective)")).toBeInTheDocument();
    expect(screen.getByText("Next time: Clean logs first.")).toBeInTheDocument();
    expect(screen.getByText(/kim: good · right call/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Note on the plan"), { target: { value: "cleaned by hand" } });
    fireEvent.click(screen.getByRole("button", { name: "I fixed it" }));
    await waitFor(() => {
      const post = fetch.mock.calls.find((c) => (c[1] as RequestInit | undefined)?.method === "POST");
      expect(JSON.parse(String((post![1] as RequestInit).body))).toEqual({ target: "plan", value: "fixed", note: "cleaned by hand" });
    });
  });

  it("shows the formation judgment of the alerts that ended up in the incident, with its priority", async () => {
    const { qc } = mount();
    render(<QueryClientProvider client={qc}><FormationPanel incidentId={42} permissions={["incident.view"]} /></QueryClientProvider>);
    expect(await screen.findByText("Formation (shadow)")).toBeInTheDocument();
    expect(screen.getByText("P1")).toBeInTheDocument();
    expect(screen.getByText("reason 5")).toBeInTheDocument();
  });

  it("shows each step's judgment and reason when the agent acts, and lets a person stop the plan", async () => {
    const { fetch, qc } = mount();
    render(<QueryClientProvider client={qc}><AgentPlanPanel incidentId={44} permissions={["incident.view", "incident.resolve"]} /></QueryClientProvider>);
    expect(await screen.findByText("Agent plan")).toBeInTheDocument();
    expect(screen.getByText("auto")).toBeInTheDocument();
    expect(screen.getByText("Why: plan scope verify_only")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "ask #12" })).toHaveAttribute("href", "#ask/12");
    fireEvent.click(screen.getByRole("button", { name: "Stop the plan" }));
    await waitFor(() => expect(fetch.mock.calls.some((c) => String(c[0]) === "/api/incidents/44/agent-stop")).toBe(true));
  });

  it("stay hidden when the agent never looked at the incident", async () => {
    const { fetch, qc } = mount();
    const { container } = render(
      <QueryClientProvider client={qc}>
        <AgentPlanPanel incidentId={43} permissions={["incident.view"]} />
        <FormationPanel incidentId={43} permissions={["incident.view"]} />
      </QueryClientProvider>,
    );
    await waitFor(() => expect(fetch).toHaveBeenCalled());
    expect(container).toBeEmptyDOMElement();
  });
});
