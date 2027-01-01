// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { ReactElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setCsrfToken } from "../../api/client";
import type { IncidentList, MeResponse } from "../../api/types";
import { ToastProvider } from "../../components/ui/Toast";
import { parseHash } from "../../router/hashRouter";
import { Answer } from "../ask/Answer";
import { AskPage } from "../ask/AskPage";
import { SchedulesPage } from "../schedules/SchedulesPage";
import { AskDetailPage, AskWaitingIndicator, type AskDetailResponse, type AskItem } from "../ask/AskDetailPage";
import { resolveDecisionDeepLink } from "../decisions/DecisionsInboxPage";
import { IncidentsPage, type IncidentStatusResponse } from "../incidents/IncidentsPage";
import { ActionLogsPage } from "../action-logs/ActionLogsPage";
import { CRON_PRESETS, ScheduleEditorPage } from "../schedules/ScheduleEditorPage";
import { ExecDetailPage, type ExecutionDetailResponse } from "./ExecDetailPage";
import { isActiveRunStatus } from "./RunSignals";
import { RunsPage } from "./RunsPage";

const ADMIN_ME: MeResponse = {
  username: "kim",
  role: "admin",
  roles: ["admin"],
  permissions: [
    "view",
    "run.execute",
    "run.approve",
    "schedule.manage",
    "ask.view",
    "ask.manage",
    "incident.view",
    "incident.resolve",
    "event.manage",
  ],
  level: "critical",
  csrf: "csrf-ops",
  welcome_seen: true, vgent_port: 7800,
};

const VIEWER_NO_INCIDENTS: MeResponse = {
  username: "viewer",
  role: "viewer",
  roles: ["viewer"],
  permissions: ["view"],
  level: "",
  csrf: "csrf-viewer",
  welcome_seen: true, vgent_port: 7800,
};

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function renderWithProviders(ui: ReactElement) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, gcTime: 0 } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <ToastProvider>{ui}</ToastProvider>
    </QueryClientProvider>,
  );
}

describe("PR6 Operations (Runs, Logs, Schedules, Ask, Incidents)", () => {
  beforeEach(() => {
    setCsrfToken("csrf-ops");
    window.location.hash = "#runs";
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    cleanup();
  });

  it("ExecDetailPage pins /log/page while running and stops polling immediately upon completed", async () => {
    vi.useFakeTimers();

    expect(isActiveRunStatus("running")).toBe(true);
    expect(isActiveRunStatus("queued")).toBe(false);
    expect(isActiveRunStatus("pending")).toBe(false);
    expect(isActiveRunStatus("completed")).toBe(false);
    expect(isActiveRunStatus("failed")).toBe(false);
    expect(isActiveRunStatus("canceled")).toBe(false);
    expect(isActiveRunStatus("cancelled")).toBe(false);
    expect(isActiveRunStatus("timeout")).toBe(false);
    expect(isActiveRunStatus("rejected")).toBe(false);

    let currentStatus = "running";
    let detailCalls = 0;
    let logCalls = 0;

    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.startsWith("/api/executions/9988776655443322/log/page")) {
        logCalls += 1;
        return jsonResponse({
          size: 300000,
          page_bytes: 150000,
          lines_total: 2500,
          page_lines: 2000,
          pages: 2,
          page: url.endsWith("?page=0") ? 0 : 1,
          lines: [
            { kind: "log", level: "runtime", text: "unexpected token" },
            { kind: "report", text: "hidden report" },
          ],
        });
      }
      if (url.endsWith("/api/executions/9988776655443322")) {
        detailCalls += 1;
        const payload: ExecutionDetailResponse = {
          execution: {
            br_exid: "9988776655443322",
            book: "disk_check",
            version: 3,
            host_id: "vid-1",
            hostname: "web-01",
            fw_exid: "",
            status: currentStatus,
            severity: "normal",
            params: { threshold: "80" },
            requester: "kim",
            created_ms: Date.now() - 5000,
            started_ms: Date.now() - 4500,
            ended_ms: currentStatus === "completed" ? Date.now() : 0,
            err_code: "",
            err_msg: "",
            result: null,
          },
          events: [
            {
              seq: 1,
              time_ms: Date.now() - 2000,
              step: "check",
              kind: "report",
              data: [{ mount: "/", used_pct: 72 }],
            },
          ],
          log_total: logCalls,
          log_shown_max: 2000,
        };
        return jsonResponse(payload);
      }
      return jsonResponse({ error: `unexpected ${url}` }, 404);
    });

    renderWithProviders(<ExecDetailPage me={ADMIN_ME} br_exid="9988776655443322" />);

    // Initial load: both detail and /log/page are fetched
    await act(async () => {
      await vi.advanceTimersByTimeAsync(100);
    });
    expect(detailCalls).toBe(1);
    expect(logCalls).toBe(1);
    expect(screen.getByRole("link", { name: /^disk_check v\d+$/ })).toHaveAttribute("href", expect.stringMatching(/^#books\/disk_check\/\d+$/));
    expect(screen.getByText("Live")).toBeInTheDocument();
    expect(screen.getByText(/"used_pct": 72/)).toBeInTheDocument();
    expect(screen.queryByText("hidden report")).toBeNull();
    expect(screen.getByText("Download full log")).toHaveAttribute("href", "/api/executions/9988776655443322/log");
    fireEvent.click(screen.getByRole("button", { name: "1" }));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(100);
    });
    expect(screen.getByText(/Page 1 of 2/)).toBeInTheDocument();
    const pinnedCalls = logCalls;

    // Advance 2000ms while still running -> polls detail AND /log/page again
    await act(async () => {
      await vi.advanceTimersByTimeAsync(2000);
    });
    expect(detailCalls).toBeGreaterThanOrEqual(2);
    expect(logCalls).toBeGreaterThan(pinnedCalls);
    expect(
      fetchMock.mock.calls
        .filter(([url]) => String(url).includes("/log/page"))
        .slice(1)
        .every(([url]) => String(url).endsWith("?page=0")),
    ).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Newest" }));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(100);
    });
    expect(screen.getByText(/Page 2 of 2/)).toBeInTheDocument();

    // Switch backend status to completed and advance one poll tick so UI observes completion
    currentStatus = "completed";
    await act(async () => {
      await vi.advanceTimersByTimeAsync(2000);
    });
    expect(screen.queryByText("Live")).not.toBeInTheDocument();

    const settledDetailCalls = detailCalls;
    const settledLogCalls = logCalls;

    // Advance 10 full seconds after completion -> zero additional polls
    await act(async () => {
      await vi.advanceTimersByTimeAsync(10_000);
    });
    expect(detailCalls).toBe(settledDetailCalls);
    expect(logCalls).toBe(settledLogCalls);
    expect(fetchMock).toHaveBeenCalled();
  });

  it("ScheduleEditorPage applies Cron presets and renders /api/schedules/preview output", async () => {
    const previewBodies: Array<Record<string, unknown>> = [];
    const t1 = Date.UTC(2026, 11, 14, 9, 0, 0);
    const t2 = Date.UTC(2026, 11, 21, 9, 0, 0);

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith("/api/scripts/book")) {
        return jsonResponse({ items: [{ name: "disk_cleanup" }] });
      }
      if (url.endsWith("/api/scripts/flow")) {
        return jsonResponse({ items: [{ name: "rolling_restart" }] });
      }
      if (url.endsWith("/api/action-groups")) {
        return jsonResponse({ groups: [{ name: "web-prod" }] });
      }
      if (url.endsWith("/api/schedules/preview")) {
        const body = JSON.parse(String(init?.body || "{}")) as Record<string, unknown>;
        previewBodies.push(body);
        return jsonResponse({
          upcoming: [t1, t2],
          severity: "major",
          run_max: "minor",
          within_run_as: false,
          reviewed: true,
          hosts: 4,
        });
      }
      return jsonResponse({ error: `unexpected ${url}` }, 404);
    });

    const editor = renderWithProviders(<ScheduleEditorPage me={ADMIN_ME} scheduleId={null} />);
    const layout = editor.container.querySelector("[data-page-layout=settings]");
    expect(layout).toHaveAttribute("data-has-subnav", "false");
    expect(layout).toHaveAttribute("data-settings-density", "form");

    // Verify all CRON_PRESETS buttons render
    for (const [, label] of CRON_PRESETS) {
      expect(screen.getByRole("button", { name: label })).toBeInTheDocument();
    }

    // Click "Every Monday 09:00" preset ("0 9 * * 1")
    fireEvent.click(screen.getByRole("button", { name: "Every Monday 09:00" }));
    const cronInput = screen.getByLabelText(/When \(cron/i) as HTMLInputElement;
    expect(cronInput.value).toBe("0 9 * * 1");

    // Wait for debounced /api/schedules/preview to resolve and render
    await waitFor(() => {
      expect(previewBodies.some((b) => b.cron === "0 9 * * 1")).toBe(true);
    });

    const previewBox = screen.getByTestId("schedule-preview");
    await waitFor(() => {
      expect(previewBox.textContent).toContain("above Run as level (minor): runs will be refused");
      expect(previewBox.textContent).toContain("4 host(s) now");
      expect(previewBox.textContent).toContain("Next runs:");
    });
  });

  const aiSchedule = {
    id: "s1", name: "daily", kind: "ask", prompt: "Check disk space", run_as: "mcp:kim_ai",
    run_max: "minor", ai_limits: { max_turns: 4, max_tokens: 550, max_cost_micros: 125000 },
    last_status: "failed", last_ref: "ask:12",
    enabled: true, cron: "0 9 * * *", created_by: "kim",
  };

  it("lists each schedule's Run as and warns when its runs would be refused now", async () => {
    const book = {
      id: "s2", name: "nightly", kind: "book", target: "restart", group: "macos", targets: "all", run_as: "operman",
      run_max: "", within_run_as: false, refused_now: "would be refused now (normal > nothing)", severity: "normal",
      enabled: true, cron: "0 3 * * *", created_by: "admin", last_status: "role_exceeded", last_ref: "",
    };
    vi.spyOn(globalThis, "fetch").mockResolvedValue(jsonResponse({ schedules: [book] }));
    renderWithProviders(<SchedulesPage me={ADMIN_ME} route={parseHash("#schedules")} />);
    expect(await screen.findByTestId("refused-now-nightly")).toHaveTextContent("would be refused now (normal > nothing)");
    expect(screen.getByRole("columnheader", { name: "Run as" })).toBeInTheDocument();
    expect(screen.getByText("operman")).toBeInTheDocument();
  });

  it("lists scheduled Ask requests separately and links the last Ask", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(jsonResponse({ schedules: [aiSchedule] }));
    renderWithProviders(<SchedulesPage me={ADMIN_ME} route={parseHash("#schedules")} />);
    expect(await screen.findByText("Ask")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Ask #12" })).toHaveAttribute("href", "#ask/12");
    expect(screen.queryByRole("button", { name: "Edit" })).not.toBeInTheDocument();
    const toggle = screen.getByRole("checkbox", { name: "Enable daily" });
    expect(toggle).toBeEnabled();
    expect(toggle).toBeChecked();
  });

  it.each([true, false])("allows management, editing and changing Run as of AI schedules (enabled=%s)", async (enabled) => {
    const schedule = { ...aiSchedule, enabled, run_max: "major", reviewed: true };
    const fetch = vi.spyOn(globalThis, "fetch").mockResolvedValue(jsonResponse({ schedule, runs: [] }));
    renderWithProviders(<SchedulesPage me={ADMIN_ME} route={parseHash("#schedules/s1")} />);
    expect(await screen.findByTestId("schedule-run-as")).toHaveTextContent("mcp:kim_ai");
    expect(screen.queryByRole("button", { name: "Approve schedule" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Change run as" }));
    fireEvent.change(screen.getByLabelText("MCP token"), { target: { value: "ops_ai" } });
    fireEvent.change(screen.getByLabelText("Reason (audited)"), { target: { value: "kim left" } });
    fireEvent.click(screen.getByRole("button", { name: "Change" }));
    await waitFor(() =>
      expect(fetch.mock.calls.some((c) => String(c[0]) === "/api/schedules/s1/run-as")).toBe(true),
    );
    const call = fetch.mock.calls.find((c) => String(c[0]) === "/api/schedules/s1/run-as")!;
    expect(JSON.parse(String((call[1] as RequestInit).body))).toEqual({ run_as: "ops_ai", reason: "kim left" });
    expect(screen.getByRole("button", { name: enabled ? "Turn off" : "Turn on" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Delete" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Edit" })).toBeInTheDocument();
  });

  it("shows AI settings and links Ask results in the summary and history", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(jsonResponse({
      schedule: aiSchedule,
      runs: [
        { planned_ms: 1000, ref: "ask:11", status: "started" },
        { planned_ms: 2000, ref: "", status: "owner_inactive" },
        { planned_ms: 3000, ref: "", status: "role_exceeded" },
      ],
    }));
    renderWithProviders(<SchedulesPage me={ADMIN_ME} route={parseHash("#schedules/daily")} />);
    expect(await screen.findByText("Check disk space")).toBeInTheDocument();
    for (const label of ["Check disk space", "mcp:kim_ai", "Runs up to minor", "4 turns · 550 tokens · $0.125",
      "owner inactive", "role exceeded"]) {
      expect(screen.getAllByText(label).length).toBeGreaterThan(0);
    }
    for (const id of [11, 12]) {
      expect(screen.getByRole("link", { name: `Ask #${id}` })).toHaveAttribute("href", `#ask/${id}`);
    }
    expect(screen.getByRole("button", { name: "Edit" })).toBeInTheDocument();
  });

  const token = (name: string, owner: string, extra: Record<string, unknown> = {}) => ({
    id: name.length, name, role: "ai-operator", created_by: "boss", created_ms: 1, last_used_ms: 0,
    revoked: false, expires_ms: 0, owner, ...extra,
  });
  const TOKENS_ME: MeResponse = { ...ADMIN_ME, permissions: [...ADMIN_ME.permissions, "tokens.own", "tokens.manage"] };
  const tokenLists = (url: string) =>
    url === "/api/me/tokens" ? { tokens: [token("kim_ai", "kim"), token("kim_old", "kim", { revoked: true })] }
    : url === "/api/mcp-tokens"
      ? { tokens: [token("kim_ai", "kim"), token("ai_ops", ""), token("lee_ai", "lee")] }
      : null;

  it("edits an AI prompt schedule: prompt and run as token are sent, no severity or book fields", async () => {
    const calls: Array<[string, string, string]> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (url, init) => {
      calls.push([String(url), init?.method ?? "GET", String(init?.body ?? "")]);
      if (init?.method === "PUT") return jsonResponse({ schedule: { ...aiSchedule } });
      const lists = tokenLists(String(url));
      if (lists) return jsonResponse(lists);
      return jsonResponse(String(url).startsWith("/api/schedules/preview") ? { upcoming: [1] } : { schedule: aiSchedule, items: [], groups: [] });
    });
    renderWithProviders(<SchedulesPage me={TOKENS_ME} route={parseHash("#schedules/s1/edit")} />);
    const promptBox = await screen.findByLabelText("Prompt");
    expect(promptBox).toHaveValue("Check disk space");
    expect(screen.queryByLabelText(/Params/)).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Allowed severity")).not.toBeInTheDocument();
    // Own live tokens and admin-issued ones; not revoked or other people's tokens.
    await screen.findByRole("option", { name: "ai_ops (ai-operator)" });
    // The chosen token's role decides what the AI may run.
    const runAs = screen.getByLabelText("Run as (MCP token)");
    expect(runAs).toHaveValue("kim_ai");
    expect(screen.getByRole("option", { name: "kim_ai (ai-operator)" })).toBeInTheDocument();
    expect(screen.queryByRole("option", { name: /kim_old/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("option", { name: /lee_ai/ })).not.toBeInTheDocument();
    fireEvent.change(promptBox, { target: { value: "Check memory" } });
    fireEvent.change(runAs, { target: { value: "ai_ops" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(calls.some(([, m]) => m === "PUT")).toBe(true));
    const body = JSON.parse(calls.find(([, m]) => m === "PUT")![2]);
    expect(body).toMatchObject({ kind: "ask", prompt: "Check memory", run_as: "ai_ops", params: {} });
    expect(body.ai_max_severity).toBeUndefined();
    expect(body.ai_mode).toBeUndefined();
    expect(body.group).toBeUndefined();
  });

  it("points to the MCP page when there is no token to run an AI schedule as", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (url) => jsonResponse(
      String(url).startsWith("/api/schedules/preview") ? { upcoming: [1] }
      : String(url).includes("tokens") ? { tokens: [] } : { items: [], groups: [] },
    ));
    renderWithProviders(<SchedulesPage me={TOKENS_ME} route={parseHash("#schedules/new")} />);
    fireEvent.change(await screen.findByLabelText("Runs"), { target: { value: "ask" } });
    expect(await screen.findByText(/No MCP token you may choose/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "MCP Tokens" })).toHaveAttribute("href", "#mcp");
  });

  it("creates an AI prompt schedule from the Runs choice", async () => {
    const calls: Array<[string, string, string]> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (url, init) => {
      calls.push([String(url), init?.method ?? "GET", String(init?.body ?? "")]);
      if (init?.method === "POST" && String(url) === "/api/schedules") return jsonResponse({ schedule: { ...aiSchedule, id: "n1" } });
      const lists = tokenLists(String(url));
      if (lists) return jsonResponse(lists);
      return jsonResponse(String(url).startsWith("/api/schedules/preview") ? { upcoming: [1] } : { items: [], groups: [] });
    });
    renderWithProviders(<SchedulesPage me={TOKENS_ME} route={parseHash("#schedules/new")} />);
    fireEvent.change(await screen.findByLabelText("Runs"), { target: { value: "ask" } });
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "mem_watch" } });
    fireEvent.change(screen.getByLabelText("Prompt"), { target: { value: "Watch memory" } });
    // No token is picked for the person: the select shows "Choose a token" until one is chosen.
    await waitFor(() => expect(screen.getByRole("option", { name: /^kim_ai/ })).toBeInTheDocument());
    expect(screen.getByLabelText("Run as (MCP token)")).toHaveValue("");
    fireEvent.change(screen.getByLabelText("Run as (MCP token)"), { target: { value: "kim_ai" } });
    fireEvent.click(screen.getByRole("button", { name: "Create" }));
    await waitFor(() => expect(calls.some(([u, m]) => u === "/api/schedules" && m === "POST")).toBe(true));
    const body = JSON.parse(calls.find(([u, m]) => u === "/api/schedules" && m === "POST")![2]);
    expect(body).toMatchObject({ name: "mem_watch", kind: "ask", prompt: "Watch memory", run_as: "kim_ai" });
    expect(body.ai_max_severity).toBeUndefined();
  });

  it.each([
    [true, true, "AI on", false],
    [false, true, "AI API not configured", true],
    [false, false, "AI API not configured", false],
  ] as const)("shows configured=%s settings=%s", async (configured, allowed, label, link) => {
    const runner = {
      configured, llm_configured: configured, error: configured ? null : "ai not configured",
      provider: "gemini", model: "flash", running: 2, max: 3,
    };
    vi.spyOn(globalThis, "fetch").mockResolvedValue(jsonResponse({ items: [], runner }));
    const me = allowed ? { ...ADMIN_ME, permissions: [...ADMIN_ME.permissions, "pilot.view"] } : ADMIN_ME;
    renderWithProviders(<AskPage me={me} route={parseHash("#ask")} />);
    expect(await screen.findByText(label)).toBeInTheDocument();
    expect(screen.getByText(/2 running/)).toBeInTheDocument();
    expect(document.querySelector('a[href="/pilot/#settings"]') !== null).toBe(link);
    if (configured) expect(screen.getByText("gemini / flash")).toBeInTheDocument();
    else expect(screen.getByText(/New requests are refused/)).toBeInTheDocument();
    expect(screen.queryByText(/CLI runner/)).not.toBeInTheDocument();
  });

  it("shows AI (LLM) off on the Ask page with one message pointing to Settings → VPILOT instances", async () => {
    const runner = { configured: true, llm_configured: true, disabled: true, error: "ai disabled", provider: "gemini", model: "flash", running: 0, max: 4 };
    vi.spyOn(globalThis, "fetch").mockResolvedValue(jsonResponse({ items: [], runner }));
    renderWithProviders(<AskPage me={ADMIN_ME} route={parseHash("#ask")} />);
    expect(await screen.findByText("AI (LLM) off")).toBeInTheDocument();
    expect(screen.queryByText("AI on")).not.toBeInTheDocument();
    expect(screen.queryByText(/VPILOT console → AI settings/)).toBeNull();
    // Without vpilot.manage: ask an admin, no link.
    expect(screen.getByText(/Ask an admin to turn AI on \(Settings → VPILOT instances\)/)).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /VPILOT instances/ })).toBeNull();
    expect(screen.getByRole("button", { name: "Ask" })).toBeDisabled();
  });

  it("reopens canceled requests and shows calls when there are no turns", async () => {
    const fetch = vi.spyOn(globalThis, "fetch").mockImplementation(async () => jsonResponse({
      item: { id: 9, status: "canceled", text: "Check logs", requester: "alice", created_ms: 1000 },
      runs: [], usage: { provider: "openai", model: "local", calls: 2, turns: 0,
        input_tokens: 10, output_tokens: 2, cost_usd: 0 },
    }));
    renderWithProviders(<AskDetailPage me={ADMIN_ME} askId="9" />);
    fireEvent.click(await screen.findByRole("button", { name: "Reopen" }));
    expect(screen.getByText(/2 calls · 12 tokens · est\. \$0\.0000/)).toBeInTheDocument();
    expect(fetch).toHaveBeenCalledWith("/api/ask/9/reopen", expect.objectContaining({ method: "POST" }));
    expect(await screen.findByText("Reopened #9")).toBeInTheDocument();
  });

  it("AskDetailPage displays waiting-on deciders and invokes reject and reopen endpoints", async () => {
    let status: "waiting" | "rejected" | "new" = "waiting";
    const postedCalls: Array<{ url: string; body: unknown }> = [];

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const method = (init?.method || "GET").toUpperCase();

      if (method === "GET" && url.endsWith("/api/ask/42")) {
        const res: AskDetailResponse = {
          usage: {
            provider: "openai", model: "local", calls: 3, turns: 2,
            input_tokens: 100, output_tokens: 24, cost_usd: 0.01234,
          },
          item: {
            id: 42,
            source: "slack",
            requester: "alice",
            text: "Restart nginx on web-01 if memory > 90%",
            payload: null,
            count: 1,
            status,
            waiting_on: status === "waiting" ? "approval:apr-99" : "",
            waiting:
              status === "waiting"
                ? {
                    kind: "approval",
                    id: "apr-99",
                    what: "ActionBook restart_nginx v2",
                    hosts: ["web-01"],
                    deciders: ["kim", "lead"],
                    why: "rule 1: new_target",
                    step: "step 1 of 2",
                    status: "pending",
                  }
                : null,
            result: status === "rejected" ? "rejected by kim: duplicate" : "",
            log: [{ ms: Date.now() - 1000, kind: "waiting", text: "waiting for kim or lead" }],
            created_ms: Date.now() - 15_000,
            last_ms: Date.now() - 1000,
          },
          runs: [
            {
              id: 7,
              runner: "vserv",
              started_ms: Date.now() - 10_000,
              ended_ms: Date.now() - 2000,
              exit_code: null,
              session: "sess-1",
              output: "Requested approval apr-99",
            },
          ],
        };
        return jsonResponse(res);
      }

      if (method === "POST" && url.endsWith("/api/ask/42/reject")) {
        postedCalls.push({ url, body: init?.body ? JSON.parse(String(init.body)) : null });
        status = "rejected";
        return jsonResponse({ status: "rejected" });
      }

      if (method === "POST" && url.endsWith("/api/ask/42/reopen")) {
        postedCalls.push({ url, body: init?.body ? JSON.parse(String(init.body)) : null });
        status = "new";
        return jsonResponse({ status: "new" });
      }

      return jsonResponse({ error: `unexpected ${method} ${url}` }, 404);
    });

    renderWithProviders(<AskDetailPage me={ADMIN_ME} askId="42" />);

    // Waiting-on indicator names deciders, item, host, step, and reason
    const waitingBanner = await screen.findByTestId("ask-waiting-indicator");
    expect(screen.getByText(/openai \/ local · 2 turns · 124 tokens · est\. \$0\.0123/)).toBeInTheDocument();
    expect(waitingBanner.textContent).toContain("waiting for kim or lead");
    expect(waitingBanner.textContent).toContain("ActionBook restart_nginx v2");
    expect(waitingBanner.textContent).toContain("on web-01");
    expect(waitingBanner.textContent).toContain("step 1 of 2");
    expect(waitingBanner.textContent).toContain("rule 1: new_target");
    expect(screen.getByText(/stopped to wait for a decision/i)).toBeInTheDocument();

    // Open Reject dialog, enter note, and confirm
    fireEvent.click(screen.getByRole("button", { name: /^Reject$/i }));
    const noteInput = await screen.findByLabelText(/Note \(optional\)/i);
    fireEvent.change(noteInput, { target: { value: "duplicate" } });
    const rejectButtons = screen.getAllByRole("button", { name: /^Reject$/i });
    fireEvent.click(rejectButtons[rejectButtons.length - 1]);

    await waitFor(() => {
      expect(postedCalls.some((c) => c.url.endsWith("/api/ask/42/reject"))).toBe(true);
    });
    expect(postedCalls[0].body).toEqual({ note: "duplicate" });

    // Once rejected, Reopen button appears and calls POST /api/ask/42/reopen
    const reopenBtn = await screen.findByRole("button", { name: /Reopen/i });
    fireEvent.click(reopenBtn);

    await waitFor(() => {
      expect(postedCalls.some((c) => c.url.endsWith("/api/ask/42/reopen"))).toBe(true);
    });
  });

  it("IncidentsPage blocks users without incident.view and calls dead-event reprocess endpoints", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    // 1. Missing incident.view permission -> blocked without any API calls
    const { unmount } = renderWithProviders(<IncidentsPage me={VIEWER_NO_INCIDENTS} route={parseHash("#incidents")} />);
    expect(screen.getByText(/Access denied/i)).toBeInTheDocument();
    expect(screen.getByText(/incident\.view/i)).toBeInTheDocument();
    expect(fetchSpy).not.toHaveBeenCalled();
    unmount();

    // 2. Authorized user -> renders incidents + dead events and triggers single + batch reprocess
    const reprocessCalls: string[] = [];
    fetchSpy.mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const method = (init?.method || "GET").toUpperCase();

      if (method === "GET" && url.includes("/api/incidents")) {
        const res: IncidentList = {
          incidents: [
            {
              id: 101,
              name: "other",
              by: { host: "web-01" },
              attrs: { tier: "web" },
              group_key: "76a179e080d37962",
              title: "CPU high on web-01",
              max_severity: "critical",
              count: 3,
              opened: true,
              root_id: 101,
              prev_id: 0,
              responses: ["auto_triage"],
              created_ms: Date.now() - 60_000,
              last_alert_ms: Date.now() - 60_000,
              session_open: true,
              recurred: 0,
              sources: ["whatap"],
              notified: true,
              actions: [{ response: "auto_triage", phase: "do", kind: "flow", status: "done", ref: "flow-1", outcome: "unchanged" }],
              runs: [{ kind: "flow", name: "triage_cpu", status: "completed", link: "runs/flow/flow-1" }],
              state: "open",
              resolved_ms: 0,
              resolved_by: "",
              resolved_note: "",
              mode: "alerts",
              sender_key: "",
              sender_url: "",
              sender_state: "",
              ack_ms: 0,
              ack_by: "",
              held: false,
            },
          ],
          next_before: null,
        };
        return jsonResponse(res);
      }

      if (method === "GET" && url.endsWith("/api/incident-status")) {
        const res: IncidentStatusResponse = {
          processor: { enabled: true },
          queued: 0,
          waiting_alerts: 1,
          dead: [
            {
              id: 77,
              source: "alertmanager",
              received_ms: Date.now() - 120_000,
              tries: 3,
              error: "not JSON: unexpected EOF",
            },
          ],
        };
        return jsonResponse(res);
      }

      if (
        method === "POST" &&
        (url.endsWith("/api/event-dead/77/reprocess") || url.endsWith("/api/event-dead/reprocess"))
      ) {
        reprocessCalls.push(url);
        return jsonResponse({ requeued: 1 });
      }

      return jsonResponse({ error: `unexpected ${method} ${url}` }, 404);
    });

    renderWithProviders(<IncidentsPage me={ADMIN_ME} route={parseHash("#incidents")} />);

    expect(await screen.findByText("CPU high on web-01")).toBeInTheDocument();
    expect(await screen.findByText(/Dead events \(1\)/i)).toBeInTheDocument();

    // Single reprocess
    fireEvent.click(screen.getByRole("button", { name: /^Reprocess$/i }));
    await waitFor(() => {
      expect(reprocessCalls.some((u) => u.endsWith("/api/event-dead/77/reprocess"))).toBe(true);
    });

    // Batch reprocess all
    fireEvent.click(screen.getByRole("button", { name: /^Reprocess all$/i }));
    await waitFor(() => {
      expect(reprocessCalls.some((u) => u.endsWith("/api/event-dead/reprocess"))).toBe(true);
    });
  });

  it("pauses list polls while editing dates", async () => {
    vi.useFakeTimers();
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async () => jsonResponse({ total: 0, page: 0, size: 50, executions: [], runs: [] }));
    renderWithProviders(<RunsPage me={ADMIN_ME} route={parseHash("#runs")} />);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3100);
    });
    // Both tabs load once; only the open tab polls after 3 s.
    expect(fetchMock).toHaveBeenCalledTimes(3);
    fireEvent.focus(screen.getByLabelText("From"));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(6000);
    });
    expect(fetchMock).toHaveBeenCalledTimes(3);
    fireEvent.blur(screen.getByLabelText("From"));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3100);
    });
    expect(fetchMock.mock.calls.length).toBeGreaterThanOrEqual(4);
  });

  it("polls only the open tab every 3 s; the other tab's count refreshes once a minute", async () => {
    vi.useFakeTimers();
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async () => jsonResponse({ total: 0, page: 0, size: 50, executions: [], runs: [] }));
    renderWithProviders(<RunsPage me={ADMIN_ME} route={parseHash("#runs")} />);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(60_500);
    });
    const urls = fetchMock.mock.calls.map(([u]) => String(u));
    const open = urls.filter((u) => u.startsWith("/api/executions?")).length;
    const other = urls.filter((u) => u.startsWith("/api/flow-runs?")).length;
    expect(open).toBeGreaterThanOrEqual(20);
    // First load plus at most one refresh in 60 s, not one every 3 s.
    expect(other).toBeLessThanOrEqual(2);
    expect(urls.filter((u) => u.startsWith("/api/flow-runs?")).every((u) => u.includes("size=1&"))).toBe(true);
  });

  it("posts cancellation without a body and reloads the outcome and parent link", async () => {
    const base = "/api/executions/9988776655443322";
    let canceled = false;
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      if (String(input) === base + "/cancel") {
        canceled = true;
        return jsonResponse({ canceled });
      }
      if (String(input) === base + "/log/page")
        return jsonResponse({ page: 0, pages: 1, page_bytes: 0, size: 0, lines_total: 0, page_lines: 2000, lines: [] });
      return jsonResponse({
        execution: {
          br_exid: "9988776655443322",
          fw_exid: "9988776655443321",
          status: canceled ? "canceled" : "sent",
          book: "deploy",
        },
        events: [],
      });
    });
    renderWithProviders(<RunsPage me={ADMIN_ME} route={parseHash("#runs/exec/9988776655443322")} />);
    expect(await screen.findByText("ActionFlow run")).toHaveAttribute("href", "#runs/flow/9988776655443321");
    fireEvent.click(screen.getByText("Cancel"));
    expect(await screen.findByText("canceled")).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      base + "/cancel",
      expect.objectContaining({ method: "POST", body: undefined, headers: { "x-csrf-token": "csrf-ops" } }),
    );
    expect(screen.queryByText("Cancel")).toBeNull();
  });

  it("keeps full IDs, requests totals and resets both server pages for a local date", async () => {
    const calls: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      calls.push(url);
      const qs = new URL(url, "http://localhost").searchParams;
      const page = Number(qs.get("page")),
        size = Number(qs.get("size"));
      return jsonResponse(
        url.startsWith("/api/executions")
          ? {
              page,
              size,
              total: 501,
              executions: [
                { br_exid: "9999888877776666", book: "inspect", status: "sent", started_ms: 100, ended_ms: 1300 },
              ],
              alive: {
                "9999888877776666": { last_event_ms: 0, host_offline_since_ms: 100, offline_grace_ms: 7200000 },
              },
            }
          : { page, size, total: 100, runs: [{ fw_exid: "9999888877776665", name: "release" }] },
      );
    });
    expect(parseHash("#runs/9999888877776666").segments).toEqual(["exec", "9999888877776666"]);
    renderWithProviders(<RunsPage me={ADMIN_ME} route={parseHash("#runs")} />);
    expect(await screen.findByText("inspect")).toHaveAttribute("href", "#runs/exec/9999888877776666");
    expect(screen.getByText("501 in all")).toBeInTheDocument();
    expect(screen.getByText("1.2s")).toBeInTheDocument();
    expect(screen.getByText(/last log none yet/)).toBeInTheDocument();
    expect(calls).toContain("/api/flow-runs?page=0&size=1&from_ms=0&to_ms=0");
    fireEvent.click(screen.getByRole("button", { name: "11" }));
    await waitFor(() => expect(calls).toContain("/api/executions?page=10&size=50&from_ms=0&to_ms=0"));
    fireEvent.click(screen.getByRole("tab", { name: /Workflow runs/ }), { button: 0 });
    expect(await screen.findByText("release")).toHaveAttribute("href", "#runs/flow/9999888877776665");
    fireEvent.click(screen.getByRole("button", { name: "2" }));
    await waitFor(() => expect(calls).toContain("/api/flow-runs?page=1&size=50&from_ms=0&to_ms=0"));
    fireEvent.change(screen.getByLabelText("To"), { target: { value: "2026-12-10" } });
    const end = new Date(2026, 11, 11).getTime();
    await waitFor(() => expect(calls).toContain("/api/flow-runs?page=0&size=50&from_ms=0&to_ms=" + end));
    fireEvent.click(screen.getByRole("tab", { name: /Host book runs/ }), { button: 0 });
    await waitFor(() => expect(calls).toContain("/api/executions?page=0&size=50&from_ms=0&to_ms=" + end));
  });
  it("loads snapshot zero on demand and matches book bars from the flow tail", async () => {
    const base = "/api/flow-runs/9999888877776665";
    const calls: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      calls.push(url);
      if (url.includes("/vars"))
        return jsonResponse({
          snapshots: [{ n: 0, step: "deploy", call_index: 1 }],
          selected: url.endsWith("n=0") ? { n: 0, vars: { count: 42 } } : null,
        });
      if (url.endsWith("/log/page")) return jsonResponse({ page: 0, pages: 1, page_bytes: 0, size: 0, lines_total: 0, page_lines: 2000, lines: [] });
      return jsonResponse({
        run: {
          fw_exid: "9999888877776665",
          name: "release",
          durable: true,
          resumed_ms: 1000,
          status: "completed",
          created_ms: 100,
          ended_ms: 2300,
        },
        books: [
          {
            book: "restart",
            hostname: "web",
            status: "completed",
            created_ms: 200,
            ended_ms: 1200,
            br_exid: "9999888877776666",
          },
        ],
        log: [
          { kind: "step", step: "deploy", text: "start" },
          { kind: "book_start", text: "restart (br_exid 9999888877776666)", step: "deploy" },
        ],
      });
    });
    renderWithProviders(<RunsPage me={ADMIN_ME} route={parseHash("#runs/flow/9999888877776665")} />);
    expect(await screen.findByText("STEP deploy")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /restart on web · completed · 1.0 s/ })).toHaveAttribute(
      "href",
      "#runs/exec/9999888877776666",
    );
    expect(screen.getByText(/resumed after restart/)).toBeInTheDocument();
    expect(calls).not.toContain(base + "/vars");
    fireEvent.click(screen.getByRole("button", { name: "Variables" }));
    fireEvent.click(await screen.findByText("deploy"));
    expect(await screen.findByText(/"count": 42/)).toBeInTheDocument();
    expect(calls).toContain(base + "/vars?n=0");
  });
  it("pages with opaque cursors, keeps going after a partial page and distinguishes problems, alerts and success", async () => {
    const calls: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      calls.push(url);
      const first = !url.includes("cursor=");
      return jsonResponse({
        hits: [
          { kind: "runtime", text: "broken" },
          { kind: "log", level: "warn", text: "check disk" },
          { kind: "outcome", level: "completed", text: "finished" },
        ].map((line) => ({ ...line, id: "9988776655443322", source: "flow", name: "release", version: 3, time_ms: 1000 })),
        runs_scanned: 9,
        days: 7,
        limit: 200,
        from_ms: 0,
        until_ms: first ? 0 : 1000,
        // A partial page with fewer hits than the limit still offers the older page.
        partial: first,
        has_more: first,
        next_cursor: first ? "1000.42.flow/fw-1" : null,
      });
    });
    renderWithProviders(<ActionLogsPage me={ADMIN_ME} route={parseHash("#action-logs")} />);
    expect((await screen.findByText("broken")).closest("tr")).toHaveAttribute("data-line", "problem");
    expect(screen.getByText("check disk").closest("tr")).toHaveAttribute("data-line", "alert");
    expect(screen.getByText("finished").closest("tr")).toHaveAttribute("data-line", "ok");
    expect(screen.getAllByRole("link", { name: "release v3" })[0]).toHaveAttribute("href", "#runs/flow/9988776655443322");
    // A small source link opens exactly the version that ran.
    expect(screen.getAllByRole("link", { name: "source" })[0]).toHaveAttribute("href", "#flows/release/3");
    expect(screen.queryByLabelText("Order")).toBeNull();
    expect(calls[0]).not.toContain("cursor=");
    // The pager sits above and below the table.
    expect(screen.getAllByRole("button", { name: "Older" })).toHaveLength(2);
    fireEvent.click(screen.getAllByRole("button", { name: "Older" })[1]);
    expect((await screen.findAllByRole("row"))[1]).toHaveTextContent("broken");
    expect(calls.at(-1)).toContain("cursor=1000.42.flow%2Ffw-1");
    expect(screen.getAllByRole("button", { name: "Older" })[0]).toBeDisabled();
    fireEvent.click(screen.getAllByRole("button", { name: "Newer" })[0]);
    fireEvent.change(screen.getByLabelText("Kind"), { target: { value: "alerts" } });
    await waitFor(() => expect(calls.at(-1)).toMatch(/kind=alerts&days=7$/));
    fireEvent.change(screen.getByLabelText("Text"), { target: { value: " x " } });
    fireEvent.click(screen.getByText("Search"));
    expect(screen.getByText("Type at least 2 characters.")).toBeInTheDocument();
  });
  it("resolves an open incident with a note and shows who resolved it", async () => {
    const base = {
      id: 7, name: "other", by: { host: "web-1" }, group_key: "k1", title: "CPU high", max_severity: "critical", count: 1,
      opened: true, root_id: 7, prev_id: 0, responses: [], members: [], created_ms: 1000,
    };
    let resolved = false;
    const posts: Array<[string, string]> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (url, init) => {
      if (init?.method === "POST") {
        posts.push([String(url), String(init.body)]);
        resolved = true;
      }
      return jsonResponse(resolved
        ? { ...base, state: "resolved", resolved_by: "boss", resolved_ms: 2000, resolved_note: "fixed by hand" }
        : { ...base, state: "open" });
    });
    renderWithProviders(<IncidentsPage me={ADMIN_ME} route={parseHash("#incidents/7")} />);
    expect(await screen.findByText("open")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Note"), { target: { value: "fixed by hand" } });
    fireEvent.click(screen.getByRole("button", { name: /Resolve/ }));
    expect(await screen.findByText("resolved")).toBeInTheDocument();
    expect(posts[0][0]).toBe("/api/incidents/7/resolve");
    expect(JSON.parse(posts[0][1])).toEqual({ note: "fixed by hand" });
    expect(screen.getByRole("button", { name: /Reopen/ })).toBeInTheDocument();
    expect(screen.getByText("boss")).toBeInTheDocument();
  });

  it("shows a sender incident: its id and link, the ack at the sender and a held automatic response", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(jsonResponse({
      id: 9, name: "checkout", by: { source: "tool", key: "INC-9" }, attrs: { priority: "P1" }, group_key: "k9",
      title: "Checkout errors", max_severity: "critical", count: 3, opened: true, root_id: 9, prev_id: 0, responses: ["shop"],
      members: [], created_ms: 1000, state: "open", mode: "incidents", sender_key: "INC-9",
      sender_url: "https://tool.example/incidents/INC-9", sender_state: "ack", ack_ms: 2000, ack_by: "kim", held: true,
    }));
    renderWithProviders(<IncidentsPage me={ADMIN_ME} route={parseHash("#incidents/9")} />);
    expect(await screen.findByText("automatic response held")).toBeInTheDocument();
    expect(screen.getByText(/acknowledged at sender by kim/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "INC-9" })).toHaveAttribute("href", "https://tool.example/incidents/INC-9");
    expect(screen.getByTestId("sender-incident")).toHaveTextContent("ack at the sender");
  });

  it("shows what an AI schedule saw: the latest observation and earlier ones", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(jsonResponse({
      schedule: aiSchedule,
      runs: [],
      observations: [
        { id: 2, ask_id: 21, at_ms: 2000, status: "warning", summary: "/var is filling",
          findings: [{ key: "disk:/var:web-1", severity: "warning", host: "web-1", text: "/var 92%" }] },
        { id: 1, ask_id: 20, at_ms: 1000, status: "ok", summary: "all fine", findings: [] },
      ],
    }));
    renderWithProviders(<SchedulesPage me={ADMIN_ME} route={parseHash("#schedules/daily")} />);
    expect(await screen.findByText("Observations (2)")).toBeInTheDocument();
    expect(screen.getByText("/var is filling")).toBeInTheDocument();
    expect(screen.getByText("disk:/var:web-1")).toBeInTheDocument();
    expect(screen.getByText("on web-1")).toBeInTheDocument();
    expect(screen.getByText("all fine")).toBeInTheDocument();
  });

  it.each(["#schedules", "#schedules/s1"])("restricts foreign Ask links and warns viewers on %s", async (route) => {
    const schedule = { ...aiSchedule, last_status: "started", run_max: "major" };
    vi.spyOn(globalThis, "fetch").mockImplementation(async (url) => jsonResponse(
      url === "/api/ai/status" ? { ask_configured: false, configured: true } :
      { schedules: [schedule], schedule, runs: [{ planned_ms: 1, ref: "ask:8", status: "started" }] },
    ));
    renderWithProviders(<SchedulesPage me={VIEWER_NO_INCIDENTS} route={parseHash(route)} />);
    expect(await screen.findByText(/Cannot run until the AI API is configured/)).toBeInTheDocument();
    expect(screen.getAllByText("Ask dispatched").length).toBeGreaterThan(0);
    expect(screen.getByText("Ask #12 (restricted)")).toBeInTheDocument();
    if (route.includes("s1")) expect(screen.getByText("Ask #8 (restricted)")).toBeInTheDocument();
    expect(screen.queryByRole("link")).not.toBeInTheDocument();
    expect(screen.getAllByText(/Runs up to major/).length).toBeGreaterThan(0);
  });

  it.each(["#schedules", "#schedules/s2"])("warns when the schedule route has no provider on %s", async (route) => {
    const schedule = { ...aiSchedule, id: "s2", name: "weekly", run_max: "major" };
    vi.spyOn(globalThis, "fetch").mockImplementation(async (url) => jsonResponse(
      url === "/api/ai/status"
        ? { ask_configured: true, configured: true, schedule_configured: false }
        : { schedules: [aiSchedule, schedule], schedule, runs: [] },
    ));
    renderWithProviders(<SchedulesPage me={ADMIN_ME} route={parseHash(route)} />);
    const warnings = await screen.findAllByText(/Cannot run until an AI provider/);
    if (route === "#schedules") expect(warnings.some((w) => w.closest("tr")?.textContent?.includes("weekly"))).toBe(true);
  });

  it("says an AI schedule is skipped while AI (LLM) is off in VIRCA", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (url) => jsonResponse(
      url === "/api/ai/status" ? { ai_enabled: false, ask_configured: true, configured: true, schedule_configured: true } : { schedules: [aiSchedule] },
    ));
    renderWithProviders(<SchedulesPage me={ADMIN_ME} route={parseHash("#schedules")} />);
    expect(await screen.findByText(/Skipped while AI is off/)).toBeInTheDocument();
    expect(screen.getByTestId("ai-off-hint")).toHaveTextContent("MCP clients with a token are not affected");
  });

  it("restricts the token's Ask and links missing provider settings independently", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (url) => jsonResponse(
      url === "/api/ai/status" ? { ask_configured: true, configured: false } :
      { schedules: [{ ...aiSchedule, run_as: "mcp:viewer_ai" }] },
    ));
    const me = { ...VIEWER_NO_INCIDENTS, permissions: ["view", "pilot.view"] };
    renderWithProviders(<SchedulesPage me={me} route={parseHash("#schedules")} />);
    await screen.findByText(/Cannot run until an AI provider/);
    expect(screen.getByText("Ask #12 (restricted)")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "AI settings" })).toHaveAttribute("href", "/pilot/#settings");
  });

  it("explains AI field restrictions when schedules are empty", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(jsonResponse({ schedules: [] }));
    renderWithProviders(<SchedulesPage me={ADMIN_ME} route={parseHash("#schedules")} />);
    expect(await screen.findByText(/AI schedules run Ask requests/)).toHaveTextContent("read-only");
  });

  const budget = {
    used_tokens: 200, daily_max_tokens: 200, remaining_tokens: 0, tokens_exhausted: true,
    used_cost_usd: 0.25, daily_max_cost_usd: 1, remaining_cost_usd: 0.75, cost_exhausted: false,
    exhausted: true, reset_at: "00:00", timezone: "+09:00",
  };
  const runner = { configured: true, llm_configured: true, budget };

  it("preserves a blocked draft and renders inaccessible destinations as text", async () => {
    const fetch = vi.spyOn(globalThis, "fetch").mockResolvedValue(jsonResponse({ items: [], runner }));
    renderWithProviders(<AskPage me={VIEWER_NO_INCIDENTS} route={parseHash("#ask")} />);
    await screen.findByText(/Daily token budget exhausted/);
    expect(screen.getByText(/resets 00:00/)).toHaveTextContent("200 / 200 tokens · est. $0.25 / $1.00 · resets 00:00 +09:00");
    expect(screen.queryByRole("button", { name: /Webhook - Ask|Incidents/ })).toBeNull();
    expect(screen.queryByRole("link")).toBeNull();
    const input = screen.getByRole("textbox");
    fireEvent.change(input, { target: { value: "keep this" } });
    expect(screen.getByRole("button", { name: "Ask" })).toBeDisabled();
    fireEvent.submit(input.closest("form")!);
    expect(input).toHaveValue("keep this");
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("retains the draft on a failed POST", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (_url, init) => init?.method === "POST"
      ? jsonResponse({ error: "submit failed" }, 400)
      : jsonResponse({ items: [], runner: { ...runner, budget: undefined } }));
    renderWithProviders(<AskPage me={ADMIN_ME} route={parseHash("#ask")} />);
    const input = await screen.findByRole("textbox");
    fireEvent.change(input, { target: { value: "retry" } });
    fireEvent.click(screen.getByRole("button", { name: "Ask" }));
    await screen.findByText("submit failed");
    expect(input).toHaveValue("retry");
  });

  it.each([
    ["deploy", "Requests", "dp/7", "#requests/deploy/dp%2F7"],
    ["approval", "Approvals", "apr-99", "#approvals/apr-99"],
  ] as const)("opens the %s a waiting ask is blocked on", (kind, label, id, hash) => {
    const item = {
      id: 5, status: "waiting", waiting_on: `${kind}:${id}`,
      waiting: { kind, id, what: "the change" },
    } as AskItem;
    render(<AskWaitingIndicator item={item} />);
    fireEvent.click(screen.getByRole("button", { name: label }));
    expect(window.location.hash).toBe(hash);
    expect(resolveDecisionDeepLink(parseHash(window.location.hash))).toEqual({ kind, id });
  });

  it("preserves answer step numbers across a sub-bullet and a blank line", () => {
    render(<Answer text={"Steps:\n1. Check disk\n   - /var is 91%\n2. Clean logs\n\n3. Restart"} />);
    expect(screen.getByText("Check disk").closest("ol")).not.toHaveAttribute("start");
    expect(screen.getByText("/var is 91%").closest("ul")).toBeInTheDocument();
    expect(screen.getByText("Clean logs").closest("ol")).toHaveAttribute("start", "2");
    expect(screen.getByText("Restart").closest("ol")).toHaveAttribute("start", "3");
  });

  it("shows remaining budget, one turn and constrained formatting with collapsed history", async () => {
    const result = "## Report\n**Ready**\n- `ok`\n- <img src=x onerror=alert(1)>\n```\n<script>bad()</script>\n```";
    vi.spyOn(globalThis, "fetch").mockResolvedValue(jsonResponse({
      item: { id: 1, status: "done", text: "test", result, log: [{ ms: 1, kind: "done", text: result }] },
      budget, runs: [], usage: { calls: 1, turns: 1, input_tokens: 1, output_tokens: 2, cost_usd: 0.25 },
    }));
    const { container } = renderWithProviders(<AskDetailPage me={ADMIN_ME} askId="1" />);
    expect(await screen.findByText(/1 turn · 3 tokens/)).toBeInTheDocument();
    expect(screen.getByText(/Remaining today/)).toHaveTextContent("0 tokens · est. $0.75");
    expect(screen.getByRole("heading", { name: "Report" })).toBeInTheDocument();
    expect(screen.getByText("Ready").tagName).toBe("STRONG");
    expect(container.querySelectorAll("li")).toHaveLength(2);
    expect(container.querySelector("img, script")).toBeNull();
    expect(container.querySelector("pre code")).toHaveTextContent("<script>bad()</script>");
    expect(screen.getByText("View original answer").closest("details")).not.toHaveAttribute("open");
  });
});
