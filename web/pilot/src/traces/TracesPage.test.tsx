// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { parsePilotHash } from "../route";
import { TracesPage } from "./TracesPage";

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

  it("shows a run's turns and tool calls", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(Response.json({
      run_id: "ask_12_1", consumer: "ask", owner: "kim",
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
  });
});
