// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { MeResponse } from "../../api/types";
import { ToastProvider } from "../../components/ui/Toast";
import { GroupSync, syncLine } from "./GroupSync";

const me = (permissions: string[]): MeResponse => ({
  username: "admin", role: "admin", roles: ["admin"], csrf: "c", welcome_seen: true, vgent_port: 7800, decide_max: "critical", permissions,
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

function mount(body: object, permissions: string[], posts: string[] = []) {
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    if (init?.method === "POST") {
      posts.push(`${String(input)} ${String(init.body)}`);
      return Response.json({ sent: ["mac1"], skipped: [] });
    }
    return Response.json(body);
  });
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <ToastProvider>
        <GroupSync me={me(permissions)} group="web" />
      </ToastProvider>
    </QueryClientProvider>,
  );
}

describe("group host sync summary", () => {
  it("summarises hosts per lib state", () => {
    const base = { group: "web", hosts: [] };
    expect(syncLine({ ...base, total: 0, in_sync: 0, syncing: 0, failed: 0, offline: 0 })).toBe("0 hosts");
    expect(syncLine({ ...base, total: 4, in_sync: 2, syncing: 1, failed: 1, offline: 1 })).toBe("2 of 4 hosts in sync · 1 syncing · ⚠ 1 failed · 1 offline");
  });

  it("says new hosts get the functions when the group has none", async () => {
    mount({ group: "web", total: 0, in_sync: 0, syncing: 0, failed: 0, offline: 0, hosts: [] }, ["view", "deploy.decide"]);
    expect(await screen.findByText("web · 0 hosts")).toBeInTheDocument();
    expect(screen.getByText(/hosts that join get these functions automatically/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Resync group" })).toBeNull();
  });

  it("lists the hosts and resyncs one with deploy.decide", async () => {
    const posts: string[] = [];
    mount(
      { group: "web", total: 1, in_sync: 1, syncing: 0, failed: 0, offline: 0, hosts: [{ id: "v1", hostname: "mac1", online: true, lib_state: "ok", last_seen_ms: 1 }] },
      ["view", "deploy.decide", "host.inspect"],
      posts,
    );
    fireEvent.click(await screen.findByRole("button", { name: "web · 1 of 1 host in sync" }));
    expect(screen.getByRole("link", { name: "mac1" })).toHaveAttribute("href", "#hosts/inspect/v1");
    expect(screen.getByText("in sync")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Resync" }));
    await waitFor(() => expect(posts).toEqual(['/api/action-groups/web/resync {"host":"v1"}']));
  });
});
