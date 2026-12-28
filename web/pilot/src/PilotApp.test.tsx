// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ToastProvider } from "../../src/components/ui/Toast";
import { closeConsole, PilotApp } from "./PilotApp";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.useRealTimers();
  window.location.hash = "";
});

function mount(permissions: string[], extra: (url: string) => Response | null = () => null) {
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    const url = String(input);
    const hit = extra(url);
    if (hit) return hit;
    if (url === "/api/me") {
      return Response.json({ username: "ada", role: "admin", roles: ["admin"], permissions, decide_max: "critical", csrf: "c", welcome_seen: true, vgent_port: 7800 });
    }
    if (url === "/api/info") return Response.json({ node: "0 127.0.0.1:7802", version: "0.1.0", name: "ada", can_manage: true, running: 1, max_running: 8 });
    if (url === "/pilot/_nodes") return Response.json({ nodes: [{ index: 0, name: "local", addr: "127.0.0.1:7802", enabled: true, reachable: true }] });
    if (url.startsWith("/api/admin/db")) return Response.json({ databases: [{ name: "pilot", file: "pilot.db", tables: [] }], page_max: 500, query_max_rows: 0, query_timeout_sec: 0 });
    return Response.json({ error: "not mocked" }, { status: 404 });
  });
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return render(<QueryClientProvider client={qc}><ToastProvider><PilotApp /></ToastProvider></QueryClientProvider>);
}

describe("VPILOT console shell", () => {
  it("shows the system screens only to people who manage AI, and the VPILOT it talks to", async () => {
    mount(["view", "pilot.view"]);
    const nav = await screen.findByRole("navigation", { name: "VPILOT" });
    expect(within(nav).getByRole("link", { name: "AI settings" })).toBeInTheDocument();
    expect(within(nav).queryByRole("link", { name: "DB Explorer" })).toBeNull();
    expect(within(nav).queryByRole("link", { name: "VPILOT Log" })).toBeNull();
    expect(await screen.findByText(/127\.0\.0\.1:7802 · 1\/8 runs/)).toBeInTheDocument();
    expect(screen.getByTestId("virca-wordmark")).toHaveTextContent("VIRCA PILOT");
    expect(document.title).not.toContain("VIRCA PILOT");
    expect(screen.getByRole("banner")).toHaveTextContent(/^VIRCA PILOT\/Health/);
  });

  it("has the same compact footer as VIRCA: the account and icon links back to VIRCA", async () => {
    mount(["view", "pilot.view"]);
    const footer = await screen.findByTestId("sidebar-footer");
    expect(within(footer).getByTestId("account-button")).toHaveTextContent("ada · Views AI");
    expect(within(footer).getByRole("link", { name: "VIRCA console" })).toBeInTheDocument();
    expect(within(footer).getByRole("link", { name: "Help (VIRCA)" }).getAttribute("href")).toMatch(/#help$/);
    expect(within(footer).getAllByRole("tooltip", { hidden: true }).map((t) => t.textContent)).toEqual(["VIRCA console", "Help (VIRCA)"]);
  });

  it("opens the read-only DB Explorer without the SQL console for managers", async () => {
    window.location.hash = "#database";
    mount(["view", "pilot.view", "pilot.manage"]);
    const nav = await screen.findByRole("navigation", { name: "VPILOT" });
    expect(within(nav).getByRole("link", { name: "DB Explorer" })).toHaveAttribute("aria-current", "page");
    expect(await screen.findByText("Choose a table")).toBeInTheDocument();
    expect(screen.getByText(/read-only here and secret values are masked/)).toBeInTheDocument();
    expect(screen.queryByRole("tab", { name: "SQL console" })).toBeNull();
  });

  it("Close shuts the tab, or goes to VIRCA when the browser keeps it open", () => {
    vi.useFakeTimers();
    const assign = vi.fn();
    const win = { close: vi.fn(), closed: false, location: { assign } as unknown as Location };
    closeConsole(win);
    expect(win.close).toHaveBeenCalled();
    act(() => void vi.advanceTimersByTime(200));
    expect(assign).toHaveBeenCalledWith("/");
    const closed = { close: vi.fn(), closed: true, location: { assign: vi.fn() } as unknown as Location };
    closeConsole(closed);
    act(() => void vi.advanceTimersByTime(200));
    expect(closed.location.assign).not.toHaveBeenCalled();
  });

  it("asks people without a VIRCA session to sign in", async () => {
    mount([], (url) => (url === "/api/me" ? Response.json({ error: "login required" }, { status: 401 }) : null));
    expect(await screen.findByText("Sign in to VIRCA first")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("link", { name: "Open VIRCA" }));
  });
});
