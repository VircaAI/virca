// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { parsePilotHash } from "../route";
import { openInVirca, TracesPage } from "./TracesPage";

function mount(hash: string) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return render(<QueryClientProvider client={qc}><TracesPage route={parsePilotHash(hash)} /></QueryClientProvider>);
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  window.location.hash = "";
});

const run = {
  run_id: "ask_12_1", kind: "ask", ref: "ask:12", started_ms: 1_700_000_000_000, consumer: "ask", owner: "kim",
  model: "m1", turns: 2, input_tokens: 10, output_tokens: 5, cost_usd: 0.0012, duration_ms: 2500, tool_calls: 1,
  result: "ok", error: "",
};

describe("Traces", () => {
  it("lists runs for a VSERV reference across the whole retention and links back to the Ask", async () => {
    const fetch = vi.spyOn(globalThis, "fetch").mockResolvedValue(Response.json({ runs: [run], retention_days: 14 }));
    mount("#traces?ref=ask:12");
    const link = await screen.findByRole("link", { name: "ask #12" });
    expect(link).toHaveAttribute("href", "/#ask/12");
    const url = String(fetch.mock.calls[0][0]);
    expect(url).toMatch(/^\/api\/traces\?/);
    expect(url).toContain("ref=ask%3A12");
    expect(url).not.toContain("since_ms");
    expect(screen.getByText("2.5 s")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Result"), { target: { value: "error" } });
    fireEvent.click(screen.getByRole("button", { name: "Filter" }));
    expect(window.location.hash).toBe("#traces?period=24h&result=error&ref=ask%3A12");
  });

  it("pages with a keyset cursor kept in the hash, with the filters", async () => {
    const fetch = vi.spyOn(globalThis, "fetch").mockResolvedValue(Response.json({ runs: [run], next: "1700000000000:ask_12_1", retention_days: 14 }));
    mount("#traces?kind=ask");
    expect(await screen.findByText(/1 run on this page · more available/)).toBeInTheDocument();
    expect(String(fetch.mock.calls[0][0])).toContain("limit=50");
    fireEvent.click(screen.getAllByRole("button", { name: /Older/ })[0]);
    expect(window.location.hash).toBe("#traces?period=24h&kind=ask&before=1700000000000%3Aask_12_1&page=2");
    cleanup();
    fetch.mockResolvedValue(Response.json({ runs: [run], next: null, retention_days: 14 }));
    mount(window.location.hash);
    expect(await screen.findByText(/oldest page/)).toBeInTheDocument();
    const url = String(fetch.mock.calls.at(-1)![0]);
    expect(url).toContain("kind=ask");
    expect(url).toContain("before=1700000000000%3Aask_12_1");
    expect(screen.getAllByText("Page 2")).toHaveLength(2);
  });

  it("reaches an old range directly with a custom period", async () => {
    const fetch = vi.spyOn(globalThis, "fetch").mockResolvedValue(Response.json({ runs: [], next: null, retention_days: 14 }));
    mount("#traces?period=custom&from=2026-12-01&to=2026-12-02");
    await screen.findByText("No traces");
    const url = new URL(String(fetch.mock.calls[0][0]), "http://x");
    expect(Number(url.searchParams.get("since_ms"))).toBe(new Date(2026, 11, 1).getTime());
    expect(Number(url.searchParams.get("until_ms"))).toBe(new Date(2026, 11, 3).getTime());
    expect(screen.getByLabelText("From")).toHaveValue("2026-12-01");
  });

  it("shows a run's turns and tool calls", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(Response.json({
      run_id: "ask_12_1", consumer: "ask", owner: "kim", prompt_id: "work_ask", prompt_hash: "ab".repeat(32),
      summary: { turns: 1, tool_calls: 1, latency_ms: 900, input_tokens: 10, output_tokens: 5, cost_usd: 0.001 },
      entries: [{
        turn_no: 1, created_ms: 1, model: "m1", stop_reason: "tool_use", latency_ms: 900, input_tokens: 10,
        output_tokens: 5, cost_micros: 1000, error: "", user_input: "disk full?", assistant_text: "checking",
        spans: [{ call_id: "c1", tool_name: "list_hosts", input: { q: 1 }, output: "[REDACTED] web-1", duration_ms: 12, is_error: true, truncated: false }],
      }],
    }));
    mount("#traces/ask_12_1");
    expect(await screen.findByText("Turn 1")).toBeInTheDocument();
    expect(screen.getByText("disk full?")).toBeInTheDocument();
    expect(screen.getByText(/list_hosts/)).toBeInTheDocument();
    expect(screen.getByText("[REDACTED] web-1")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "ask #12" })).toHaveAttribute("href", "/#ask/12");
    // The prompt hash opens VIRCA's AI harness, which resolves it.
    expect(screen.getByRole("link", { name: /^abababababab/ })).toHaveAttribute("href", `/#settings/aiharness?hash=${"ab".repeat(32)}`);
  });

  it("opens VIRCA links in the VIRCA tab that opened the console", () => {
    const assign = vi.fn();
    const focus = vi.fn();
    const opener = { closed: false, location: { origin: window.location.origin, assign }, focus } as unknown as Window;
    const e = { preventDefault: vi.fn() };
    openInVirca(e, "/#settings/aiharness?hash=x", opener);
    expect(e.preventDefault).toHaveBeenCalled();
    expect(assign).toHaveBeenCalledWith("/#settings/aiharness?hash=x");
    expect(focus).toHaveBeenCalled();
    const plain = { preventDefault: vi.fn() };
    openInVirca(plain, "/#x", null);
    expect(plain.preventDefault).not.toHaveBeenCalled();
  });
});
