// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { LogViewer } from "../../src/features/server-log/LogViewer";

class FakeSource {
  static last: FakeSource | null = null;
  url: string;
  onmessage: ((e: { data: string }) => void) | null = null;
  onerror: (() => void) | null = null;
  closed = false;
  listeners: Record<string, () => void> = {};
  constructor(url: string) {
    this.url = url;
    FakeSource.last = this;
  }
  addEventListener(name: string, f: () => void) {
    this.listeners[name] = f;
  }
  close() {
    this.closed = true;
  }
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("VPILOT Log", () => {
  it("picks a day and follows new lines over Server-Sent Events", async () => {
    vi.stubGlobal("EventSource", FakeSource);
    const fetch = vi.spyOn(globalThis, "fetch").mockImplementation(async () =>
      Response.json({
        lines: [{ file: "2026-12-24", time_ms: 1, level: "INFO", target: "boot", text: "started" }],
        has_more: false, next_cursor: null, partial: false, files: ["2026-12-24", "2026-12-23"],
      }),
    );
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
    render(<QueryClientProvider client={qc}><LogViewer endpoint="/api/logs" follow="/api/logs/follow" title="VPILOT Log" description="" /></QueryClientProvider>);
    expect(await screen.findByText("started")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Day"), { target: { value: "2026-12-23" } });
    await vi.waitFor(() => expect(String(fetch.mock.calls.at(-1)![0])).toContain("cursor=2026-12-23%3A9007199254740991"));

    fireEvent.click(screen.getByRole("button", { name: "Follow" }));
    const src = FakeSource.last!;
    expect(src.url).toBe("/api/logs/follow?q=&level=");
    act(() => src.onmessage!({ data: JSON.stringify({ file: "2026-12-24", time_ms: 2, level: "WARN", target: "pilot", text: "live line" }) }));
    expect(screen.getByText("live line")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Stop following" }));
    expect(src.closed).toBe(true);
  });
});
