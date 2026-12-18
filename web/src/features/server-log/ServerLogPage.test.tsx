// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { ReactElement } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { MeResponse } from "../../api/types";
import { parseHash } from "../../router/hashRouter";
import { VgentLogPage } from "../vgent-log/VgentLogPage";
import { ServerLogPage } from "./ServerLogPage";

const me = (permissions: string[]): MeResponse => ({
  username: "kim",
  role: "admin",
  roles: ["admin"],
  permissions,
  decide_max: "critical",
  csrf: "c",
  welcome_seen: true,
  vgent_port: 7800,
});

const json = (data: unknown) => new Response(JSON.stringify(data), { status: 200, headers: { "content-type": "application/json" } });

function mount(ui: ReactElement) {
  const calls: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      calls.push(url);
      if (url === "/api/hosts") {
        return json([
          { virca_id: "vid-1", hostname: "web-1", state: "accepted", connected: true, tags: ["prod"] },
          { virca_id: "vid-2", hostname: "db-1", state: "accepted", connected: false, tags: [] },
          { virca_id: "vid-3", hostname: "new-1", state: "pending", connected: true, tags: [] },
        ]);
      }
      const from = url.startsWith("/api/hosts/") ? "vgent" : "vserv";
      return json({
        lines: [{ file: "2026-12-17", time_ms: 1000, level: "WARN", target: "conn", text: `${from} slow` }],
        has_more: true,
        next_cursor: "2026-12-17:10",
        partial: false,
        files: ["2026-12-17"],
      });
    }),
  );
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>);
  return calls;
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("ServerLogPage", () => {
  it("reads VSERV's log and pages older", async () => {
    const calls = mount(<ServerLogPage me={me(["log.read"])} route={parseHash("#server-log")} />);
    expect(await screen.findByText("vserv slow")).toBeInTheDocument();
    fireEvent.click(screen.getAllByRole("button", { name: "Older" })[0]);
    await waitFor(() => expect(calls.at(-1)).toBe("/api/server-log?q=&level=&cursor=2026-12-17%3A10"));
  });

  it("needs log.read", () => {
    mount(<ServerLogPage me={me(["view"])} route={parseHash("#server-log")} />);
    expect(screen.getByText("Access denied")).toBeInTheDocument();
  });
});

describe("VgentLogPage", () => {
  it("lists accepted hosts on the side and asks for nothing until one is picked", async () => {
    const calls = mount(<VgentLogPage me={me(["log.read"])} route={parseHash("#vgent-log")} />);
    const nav = await screen.findByRole("navigation", { name: "Hosts" });
    await waitFor(() => expect(nav.querySelectorAll("a")).toHaveLength(2));
    expect(screen.getByRole("link", { name: /web-1/ })).toHaveAttribute("href", "#vgent-log/vid-1");
    expect(screen.getByText("1 of 2 hosts connected")).toBeInTheDocument();
    expect(screen.getByText("Pick a host")).toBeInTheDocument();
    expect(calls.filter((c) => c.includes("/log"))).toEqual([]);
    fireEvent.change(screen.getByLabelText("Filter hosts"), { target: { value: "prod" } });
    expect(nav.querySelectorAll("a")).toHaveLength(1);
  });

  it("reads the picked host's log", async () => {
    const calls = mount(<VgentLogPage me={me(["log.read"])} route={parseHash("#vgent-log/vid-1")} />);
    expect(await screen.findByText("vgent slow")).toBeInTheDocument();
    expect(calls).toContain("/api/hosts/vid-1/log?q=&level=");
    expect(screen.getByRole("link", { name: /web-1/ })).toHaveAttribute("aria-current", "page");
  });

  it("does not ask an offline host", async () => {
    const calls = mount(<VgentLogPage me={me(["log.read"])} route={parseHash("#vgent-log/vid-2")} />);
    expect(await screen.findByText("db-1 is offline")).toBeInTheDocument();
    expect(calls.filter((c) => c.includes("/log"))).toEqual([]);
  });
});
