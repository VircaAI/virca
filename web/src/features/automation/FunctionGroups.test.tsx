// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { MeResponse } from "../../api/types";
import { ToastProvider } from "../../components/ui/Toast";
import { parseHash } from "../../router/hashRouter";
import { FunctionsPage } from "./FunctionsPage";

const me: MeResponse = {
  username: "admin", role: "admin", roles: ["admin"], csrf: "c", welcome_seen: true, vgent_port: 7800, decide_max: "critical",
  permissions: ["view", "function.write", "function.undeploy", "deploy.request"],
};

const groups = [
  { action_group: "mac", status: "deployed", deployed: { version: 1, by: "boss", ms: 1 }, pending: null, rejected: null },
  { action_group: "mac-lab", status: "rejected", deployed: null, pending: null, rejected: { id: "d1", version: 1, by: "boss", ms: 2, note: "not on lab Macs" } },
];
const files = [{ name: "disk", os: "darwin", version: 2, severity: "normal", state: "approved", created_by: "op", created_ms: 1, functions: [{ name: "a" }, { name: "b" }, { name: "c" }], groups }];

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  window.history.replaceState(null, "", "#");
});

function mount() {
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    const url = String(input);
    if (url.endsWith("/sync")) return Response.json({ group: "mac", total: 0, in_sync: 0, syncing: 0, failed: 0, offline: 0, hosts: [] });
    if (url.includes("/api/groups")) return Response.json({ groups: [{ name: "mac", os: "darwin" }, { name: "mac-lab", os: "darwin" }, { name: "web", os: "linux" }] });
    return Response.json({ files });
  });
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <ToastProvider>
        <FunctionsPage me={me} route={parseHash("#functions")} />
      </ToastProvider>
    </QueryClientProvider>,
  );
}

describe("Host Functions per action group", () => {
  it("shows one chip per group in All groups, so one group's refusal does not mark the file rejected", async () => {
    mount();
    const chips = await screen.findAllByLabelText(/^mac(-lab)?: /);
    expect(chips.map((c) => c.getAttribute("data-status"))).toEqual(["deployed", "rejected"]);
    expect(chips[1]).toHaveAccessibleName(/not on lab Macs/);
    expect(screen.getByText("approved")).toBeInTheDocument();
  });

  it("one group's view shows its status, the rejection reason, a newer version and the actions, and keeps the group in the URL", async () => {
    mount();
    fireEvent.change(await screen.findByLabelText("Action group"), { target: { value: "mac" } });
    expect(window.location.hash).toBe("#functions?group=mac");
    // A group fixes the OS: no OS filter or OS column, the OS shown once.
    expect(screen.queryByLabelText("Filter by OS")).toBeNull();
    expect(screen.getByTestId("group-os")).toHaveTextContent("darwin");
    const view0 = await screen.findByTestId("functions-group-view");
    expect(within(view0).getAllByRole("columnheader").map((h) => h.textContent)).toEqual([
      "", "File", "Latest", "File state", "Severity", "Functions", "Deploy", "Last rejection", "Actions",
    ]);
    expect(within(view0).getByRole("cell", { name: "3" })).toBeInTheDocument();
    const view = await screen.findByTestId("functions-group-view");
    // Plain text, no group chip: deployed v1 with a newer approved v2.
    expect(within(view).getByTestId("deploy-status")).toHaveTextContent(/^✓ v1 · v2 available$/);
    expect(within(view).queryByLabelText(/^mac: /)).toBeNull();
    expect(within(view).getByRole("button", { name: /Request deploy/ })).toBeInTheDocument();
    expect(within(view).getByRole("button", { name: "Undeploy disk from mac" })).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Action group"), { target: { value: "mac-lab" } });
    const lab = await screen.findByTestId("functions-group-view");
    expect(within(lab).getByTestId("deploy-status")).toHaveTextContent(/^✗ v1 rejected$/);
    expect(within(lab).getByTestId("deploy-status")).toHaveAccessibleName(/not on lab Macs/);
    expect(within(lab).getByText("v1: not on lab Macs (boss, ", { exact: false })).toBeInTheDocument();
  });

  it("the OS filter in All groups also narrows the group list to that OS", async () => {
    mount();
    const pick = await screen.findByLabelText("Action group");
    fireEvent.change(screen.getByLabelText("Filter by OS"), { target: { value: "linux" } });
    expect(within(pick).getAllByRole("option").map((o) => o.textContent)).toEqual(["All groups", "web (linux)"]);
  });
});
