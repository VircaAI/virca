// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import type { ReactElement } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { HealthPage } from "./health/HealthPage";
import { SettingsHistoryPage } from "../../src/features/settings/core/SettingsHistoryPage";
import { parsePilotHash } from "./route";
import { RunsPage, type RunsSnapshot } from "./runs/RunsPage";
import { UsagePage, type UsageReport } from "./usage/UsagePage";

function mount(ui: ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>);
}

function answer(routes: Record<string, unknown>) {
  return vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input);
    const key = Object.keys(routes).find((k) => url === k || url.startsWith(`${k}?`));
    if (!key) return Response.json({ error: `not mocked: ${init?.method ?? "GET"} ${url}` }, { status: 404 });
    const v = routes[key];
    return v instanceof Response ? v : Response.json(v);
  });
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  window.location.hash = "";
});

const row = (name: string, tokens: number, cost: number) => ({
  name, calls: 1, input_tokens: tokens, output_tokens: 0, cache_read: 0, cache_write: 0, tokens, cost_usd: cost,
});

describe("Usage", () => {
  it("makes an exhausted schedule budget share obvious and shows warnings from 80%", async () => {
    const report: UsageReport = {
      from: "2026-12-11", to: "2026-12-24", today: "2026-12-24", timezone: "+09:00", warn_pct: 80,
      daily: [{ day: "2026-12-24", ...row("", 1000, 0.1) }],
      by_model: [row("m1", 1000, 0.1)], by_consumer: [row("schedule", 1000, 0.1)], by_requester: [row("mem_watch", 1000, 0.1)],
      budgets: [
        { name: "daily_tokens", label: "Daily tokens", unit: "tokens", used: 8500, limit: 10000, pct: 85, state: "warning", message: "" },
        {
          name: "schedule_tokens", label: "AI schedules: 10% of daily tokens", unit: "tokens", used: 1000, limit: 1000, pct: 100,
          state: "exhausted", message: "daily schedule LLM budget share exceeded; resets at 00:00",
        },
        { name: "daily_cost", label: "Daily cost", unit: "usd", used: 0.1, limit: 0, pct: 0, state: "unlimited", message: "" },
      ],
    };
    answer({ "/api/usage": report });
    mount(<UsagePage route={parsePilotHash("#usage")} />);
    const alert = await screen.findByText(/exhausted today/);
    expect(alert).toHaveTextContent("AI schedules: 10% of daily tokens");
    expect(alert).toHaveTextContent("daily schedule LLM budget share exceeded");
    expect(within(screen.getByTestId("budget-schedule_tokens")).getByText("Exhausted · resets at 00:00")).toBeInTheDocument();
    expect(within(screen.getByTestId("budget-daily_tokens")).getByText("Near the limit")).toBeInTheDocument();
    expect(within(screen.getByTestId("budget-daily_cost")).getByText("Unlimited")).toBeInTheDocument();
    expect(screen.getAllByText("mem_watch").length).toBeGreaterThan(0);
    expect(screen.getByText("Tokens per day")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("From"), { target: { value: "2026-12-01" } });
    fireEvent.click(screen.getByRole("button", { name: "Show" }));
    expect(window.location.hash).toBe("#usage?from=2026-12-01");
  });
});

class FakeSource {
  static last: FakeSource | null = null;
  url: string;
  onerror: (() => void) | null = null;
  listeners: Record<string, (e: { data: string }) => void> = {};
  closed = false;
  constructor(url: string) {
    this.url = url;
    FakeSource.last = this;
  }
  addEventListener(name: string, f: (e: { data: string }) => void) {
    this.listeners[name] = f;
  }
  close() {
    this.closed = true;
  }
}

describe("Runs", () => {
  it("shows live runs from the stream with slots, busy refusals and recent runs linking to traces", async () => {
    vi.stubGlobal("EventSource", FakeSource);
    const empty: RunsSnapshot = {
      now_ms: 0, running: [], recent: [], busy_recent: 0, busy_last_ms: null, busy_window_ms: 900_000, running_slots: 0, max_running: 2,
    };
    answer({ "/api/runs": empty });
    mount(<RunsPage />);
    expect(await screen.findByText("Nothing is running")).toBeInTheDocument();
    expect(FakeSource.last!.url).toBe("/api/runs/live");
    const run = { run_id: "ask_7_1", kind: "ask", ref: "ask:7", owner: "kim", model: "m1", started_ms: Date.now() - 65_000, turn: 3, tool: "inspect_host", input_tokens: 100, output_tokens: 20, traced: true };
    act(() => FakeSource.last!.listeners.runs({
      data: JSON.stringify({ ...empty, running: [run], running_slots: 2, busy_recent: 3, recent: [{ ...run, run_id: "sched_2_9", ref: "schedule:2", ended_ms: Date.now() }] }),
    }));
    expect(screen.getByText("inspect_host")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "ask #7" })).toHaveAttribute("href", "/#ask/7");
    expect(screen.getByText(/2 \/ 2 slots/)).toBeInTheDocument();
    expect(screen.getByText(/3 refused as busy/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "sched_2_9" })).toHaveAttribute("href", "#traces/sched_2_9");
    expect(screen.getAllByText(/^1 min \d+ s$/).length).toBeGreaterThan(0);
  });
});

describe("Health", () => {
  const health = (cert: object) => ({
    version: "0.1.0", build: "vpilot 0.1.0 (macos/aarch64)", started_ms: Date.now() - 3_600_000, uptime_ms: 3_600_000,
    listen: "127.0.0.1:7802", data_dir: "/x/pilot-data", db_bytes: 2 << 20, running: 0, max_running: 8,
    vserv: { mcp_url: "http://127.0.0.1:7801/mcp", health: { checked: true, ok: false, error: "connection refused" }, last_contact: { ok_ms: 0, error_ms: 0, error: "" } },
    cert, cert_warn_days: 30,
  });

  it("warns about an expiring certificate and an unreachable VSERV, and tests providers only for managers", async () => {
    const fetch = answer({
      "/api/health": health({ state: "expiring", subject: "VIRCA vpilot", fingerprint: "abcd", not_after_ms: Date.now() + 5 * 86_400_000, days_left: 5 }),
      "/api/profiles": { profiles: [{ name: "fast", provider: "openai", model: "m-mini" }] },
      "/pilot/_nodes": { nodes: [
        { index: 0, name: "local", addr: "127.0.0.1:7802", enabled: true },
        { index: 1, name: "second", addr: "10.0.0.5:7802", enabled: true },
        { index: null, name: "spare", addr: "10.0.0.9:7802", enabled: false },
      ] },
      "/pilot/0/healthz": { ok: true, version: "0.1.0", running: 1, max_running: 8 },
      "/pilot/1/healthz": Response.json({ error: "VPILOT 10.0.0.5:7802 did not answer" }, { status: 502 }),
      "/api/settings/test": { provider: "openai", model: "m-mini", latency_ms: 42 },
    });
    const { unmount } = mount(<HealthPage canManage />);
    expect(await screen.findByText(/certificate expires in 5 days/)).toBeInTheDocument();
    expect(screen.getByText(/VSERV does not answer at http:\/\/127\.0\.0\.1:7801\/api\/health/)).toBeInTheDocument();
    expect(screen.getByText("2.0 MiB")).toBeInTheDocument();
    expect(await screen.findByText("VPILOT 10.0.0.5:7802 did not answer")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /second #1/ })).toBeInTheDocument();
    expect(screen.getByText("spare")).toBeInTheDocument();
    fireEvent.click(await screen.findByRole("button", { name: "Test fast" }));
    expect(await screen.findByText("openai / m-mini · 42 ms")).toBeInTheDocument();
    const call = fetch.mock.calls.find((c) => String(c[0]) === "/api/settings/test")!;
    expect(JSON.parse(String(call[1]!.body))).toEqual({ profile: "fast" });
    unmount();
    mount(<HealthPage canManage={false} />);
    await screen.findByText("fast");
    expect(screen.queryByRole("button", { name: /^Test / })).toBeNull();
  });

  it("says when the certificate expired", async () => {
    answer({ "/api/health": health({ state: "expired", subject: "VIRCA vpilot", fingerprint: "abcd", not_after_ms: Date.now() - 86_400_000, days_left: -1 }), "/api/profiles": { profiles: [] } });
    mount(<HealthPage canManage={false} />);
    expect(await screen.findByText(/certificate expired/)).toBeInTheDocument();
  });
});

describe("Settings history", () => {
  it("is the shared page over this VPILOT's audit: old to new, keys only as changed", async () => {
    const fetch = answer({
      "/api/settings/history": {
        entries: [
          { id: 41, at_ms: 1, actor: "ada", action: "setting.change", key: "llm.daily.max_tokens", detail: "", old: "1000", new: "2000", secret: false },
          { id: 40, at_ms: 1, actor: "ada", action: "setting.change", key: "llm.api_key", detail: "", old: "", new: "", secret: true },
        ],
        total: 2, offset: 0, limit: 50, own_history: [],
      },
    });
    mount(<SettingsHistoryPage description="This VPILOT" />);
    expect(await screen.findByText(/1000/)).toHaveTextContent("1000 → 2000");
    expect(screen.getByText(/changed \(secret/)).toBeInTheDocument();
    expect(screen.getAllByRole("link", { name: "Audit Log" })[0]).toHaveAttribute("href", "#audit?id=41");
    expect(String(fetch.mock.calls[0][0])).toContain("/api/settings/history?");
  });
});

