// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { MeResponse } from "../../api/types";
import { ToastProvider } from "../../components/ui/Toast";
import { parseHash } from "../../router/hashRouter";
import { IncidentPipelinePage, type PipelineHarness, type PipelineStatus } from "./IncidentPipelinePage";

const me = (permissions: string[]): MeResponse => ({
  username: "ada", role: "admin", roles: ["admin"], permissions, level: "critical", csrf: "c", welcome_seen: true, vgent_port: 7800,
});

const status: PipelineStatus = {
  processor: { enabled: true },
  queued: 3,
  waiting_alerts: 2,
  dead: [{ id: 7, source: "wt", received_ms: 1, tries: 5, error: "bad json" }],
  in_flight: [{ id: 1, incident_id: 42, stage: "plan", status: "running", started_ms: 1 }],
  health: {
    tasks: [
      { task: "writer", last_run_ms: 1, last_duration_ms: 2, history: [[1, 2], [2, 3]], runs: 2, processed: 4, in_flight: 0, last_error: "", last_error_ms: 0, restarts: 0 },
      { task: "processor", last_run_ms: 1, last_duration_ms: 9, history: [[1, 9], [2, 7]], runs: 2, processed: 5, in_flight: 0, last_error: "", last_error_ms: 0, restarts: 1 },
      { task: "ai", last_run_ms: 0, last_duration_ms: 0, history: [], runs: 0, processed: 0, in_flight: 0, last_error: "", last_error_ms: 0, restarts: 0 },
    ],
    warnings: [{ key: "processor_stalled", since_ms: 1, text: "the incident processor has not ticked for 200 s (tick 60 s)" }],
    writer_capacity: 4096,
    watchdog_sec: 30,
  },
  settings: {},
};

const harness: PipelineHarness = {
  intake: { channels: ["webhook"], sources: [{ name: "wt", channel: "webhook", adapter: "whatap", overrides: {}, config: { signed: true }, last_ms: 1 }], rate_per_sec: 10, rate_burst: 50, queue_max: 100000, body_max_kb: 256, commit_ms: 50, retry_max: 5 },
  adapters: { fingerprint_by: ["source", "name", "host"] },
  cluster: { tick_sec: 60, by: ["action_group", "host"], gap_min: 10, session_max_hours: 24, reopen_min: 60, open: { at_least: "warning", count: 1 } },
  agent: {
    enabled: true, runs_per_day: 50, formations_per_day: 200, processor_on: true, guide_scopes: 2,
    groups: [
      { group: "web", stage: "propose", from: "web", run_as: "mcp:ops_ai", plan_scope: "remediate" },
      { group: "*", stage: "shadow", from: "*", run_as: "", plan_scope: "verify_only" },
    ],
  },
  runs: { max_running: 2, timeout_sec: 900, session_hours: 24, raw_keep_days: 7, incident_keep_days: 90 },
};

function mount(perms: string[]) {
  const fetch = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input);
    if (init?.method === "POST") return Response.json({ requeued: 1 });
    if (url === "/api/incident-status") return Response.json(status);
    if (url === "/api/incident-pipeline/harness") return Response.json(harness);
    if (url.startsWith("/api/incident-pipeline/trace")) {
      return Response.json({ stages: [
        { stage: "received", ok: true, text: "event #5 from wt (webhook)", data: null },
        { stage: "incident", ok: false, text: "below the open level: minor < warning", data: null },
      ] });
    }
    return Response.json({}, { status: 404 });
  });
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  render(
    <QueryClientProvider client={qc}><ToastProvider><IncidentPipelinePage me={me(perms)} route={parseHash("#incident-pipeline")} /></ToastProvider></QueryClientProvider>,
  );
  return fetch;
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("Incident pipeline page", () => {
  it("shows task health, watchdog warnings and dead events with reprocess", async () => {
    const fetch = mount(["incident.view", "event.manage"]);
    expect(await screen.findByText("Processor tick")).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("has not ticked");
    expect(screen.getByRole("img", { name: "processor durations" })).toBeInTheDocument();
    expect(screen.getByText("0 / 4096")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Reprocess" }));
    await waitFor(() => expect(fetch.mock.calls.some((c) => String(c[0]) === "/api/event-dead/7/reprocess")).toBe(true));
  });

  it("hides reprocess without event.manage and shows the harness per stage", async () => {
    mount(["incident.view"]);
    await screen.findByText("Processor tick");
    expect(screen.queryByRole("button", { name: "Reprocess" })).toBeNull();
    fireEvent.click(screen.getByRole("tab", { name: "Harness" }));
    expect(screen.getByText("action_group + host")).toBeInTheDocument();
    expect(screen.getByText("mcp:ops_ai")).toBeInTheDocument();
    expect(screen.getByText("default")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Execution rules →" })).toHaveAttribute("href", "#incident-policy");
    expect(screen.getByRole("link", { name: "Incident guide →" })).toHaveAttribute("href", "#incident-guide");
  });

  it("traces an incident through the stages", async () => {
    mount(["incident.view"]);
    await screen.findByText("Processor tick");
    fireEvent.click(screen.getByRole("tab", { name: "Trace" }));
    fireEvent.change(screen.getByLabelText("Id"), { target: { value: "5" } });
    fireEvent.click(screen.getByRole("button", { name: "Trace" }));
    expect(await screen.findByText("below the open level: minor < warning")).toBeInTheDocument();
  });

  it("needs incident.view", () => {
    mount([]);
    expect(screen.getByText("Access denied")).toBeInTheDocument();
  });
});
