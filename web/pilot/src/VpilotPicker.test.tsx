// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { type PickerNode, VpilotPicker } from "./VpilotPicker";

const NODES: PickerNode[] = [
  { index: 0, name: "local", addr: "127.0.0.1:7802", enabled: true, reachable: true },
  { index: 1, name: "second", addr: "127.0.0.1:7803", enabled: true, reachable: false },
  { index: null, name: "spare", addr: "10.0.0.9:7802", enabled: false, reachable: null },
];

function mount(nodes: PickerNode[]) {
  const fetch = vi.spyOn(globalThis, "fetch").mockImplementation(async () => Response.json({ nodes }));
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  render(<QueryClientProvider client={qc}><VpilotPicker /></QueryClientProvider>);
  return fetch;
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  window.location.hash = "";
});

describe("VPILOT picker", () => {
  it("lists every VPILOT from VSERV, marks disabled and unreachable ones and shows the current one", async () => {
    const fetch = mount(NODES);
    const select = await screen.findByRole("combobox", { name: "VPILOT" });
    expect(String(fetch.mock.calls[0][0])).toBe("/pilot/_nodes");
    expect(select).toHaveValue("0");
    expect(screen.getByRole("option", { name: "local · 127.0.0.1:7802" })).toBeInTheDocument();
    expect(screen.getByRole("option", { name: "second · 127.0.0.1:7803 (unreachable)" })).toBeInTheDocument();
    const spare = screen.getByRole("option", { name: "spare · 10.0.0.9:7802 (disabled)" });
    expect(spare).toBeDisabled();
    expect(screen.getByTestId("picker-dot").className).toContain("--ok");
  });

  it("opens the chosen VPILOT on the same screen", async () => {
    const assign = vi.fn();
    vi.spyOn(window, "location", "get").mockReturnValue({ ...window.location, hash: "#traces", pathname: "/pilot/", assign } as Location);
    mount(NODES);
    fireEvent.change(await screen.findByRole("combobox", { name: "VPILOT" }), { target: { value: "1" } });
    expect(assign).toHaveBeenCalledWith(expect.stringMatching(/pilot\/1\/#traces$/));
  });

  it("is hidden with a single VPILOT", async () => {
    mount(NODES.slice(0, 1));
    await new Promise((r) => setTimeout(r, 20));
    expect(screen.queryByRole("combobox", { name: "VPILOT" })).toBeNull();
  });
});
