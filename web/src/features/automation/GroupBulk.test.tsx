// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { MeResponse } from "../../api/types";
import { ToastProvider } from "../../components/ui/Toast";
import { parseHash } from "../../router/hashRouter";
import { FunctionsPage } from "./FunctionsPage";

const me: MeResponse = {
  username: "admin", role: "admin", roles: ["admin"], csrf: "c", welcome_seen: true, vgent_port: 7800, decide_max: "critical",
  permissions: ["view", "deploy.request", "function.undeploy"],
};
const st = (status: string, extra: object = {}) => ({ action_group: "mac", status, deployed: null, pending: null, rejected: null, ...extra });
const file = (name: string, version: number, g: object) => ({
  name, os: "darwin", version, severity: "normal", state: "approved", created_by: "op", created_ms: 1, functions: [], groups: [g],
});
const FILES = [
  file("disk", 2, st("deployed", { deployed: { version: 1, by: "boss", ms: 1 } })),
  file("net", 1, st("pending", { pending: { id: "dr-9", version: 1, by: "admin", ms: 1 } })),
  file("cron", 1, st("none")),
];

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  window.history.replaceState(null, "", "#");
});

function mount(posts: { url: string; body: Record<string, unknown> }[]) {
  window.history.replaceState(null, "", "#functions?group=mac");
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input);
    if (init?.method === "POST") {
      const body = JSON.parse(String(init.body ?? "{}"));
      posts.push({ url, body });
      if (url.endsWith("/undeploy")) return Response.json({ files: [{ name: "disk", ok: !body.dry_run, used_by: body.dry_run ? ["daily"] : [] }] });
      if (url.includes("/api/deploy-requests") && body.name === "cron") return Response.json({ error: "no such function file version" }, { status: 404 });
      return Response.json({ id: "dr-new" });
    }
    if (url.endsWith("/sync")) return Response.json({ group: "mac", total: 0, in_sync: 0, syncing: 0, failed: 0, offline: 0, hosts: [] });
    if (url.includes("/api/groups")) return Response.json({ groups: [{ name: "mac", os: "darwin" }] });
    return Response.json({ files: FILES });
  });
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <ToastProvider>
        <FunctionsPage me={me} route={parseHash("#functions")} />
      </ToastProvider>
    </QueryClientProvider>,
  );
}

describe("bulk actions in one group's view", () => {
  it("requests deploys as one bundle, lists skipped rows and reports partial failures", async () => {
    const posts: { url: string; body: Record<string, unknown> }[] = [];
    mount(posts);
    fireEvent.click(await screen.findByRole("checkbox", { name: "Select all visible files" }));
    const bar = screen.getByTestId("bulk-bar");
    expect(bar).toHaveTextContent("3 selected");
    expect(within(bar).getByRole("button", { name: "Request deploy (2)" })).toBeEnabled();
    expect(within(bar).getByRole("button", { name: "Cancel my requests (1)" })).toBeEnabled();
    expect(within(bar).getByRole("button", { name: "Undeploy (1)" })).toBeEnabled();
    fireEvent.click(within(bar).getByRole("button", { name: "Request deploy (2)" }));
    expect(screen.getByText("net: v1 is already pending")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Purpose (for all of them)"), { target: { value: "disk checks" } });
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Request deploy" }));
    await waitFor(() => expect(screen.getByTestId("bulk-result")).toHaveTextContent(/done 1, skipped 1 \(net: v1 is already pending\), failed 1 \(cron: /));
    const reqs = posts.filter((p) => p.url.endsWith("/api/deploy-requests"));
    expect(reqs.map((p) => p.body.name)).toEqual(["disk", "cron"]);
    expect(new Set(reqs.map((p) => p.body.bundle)).size).toBe(1);
    expect(reqs[0].body).toMatchObject({ action_group: "mac", base_version: 1, version: 2, purpose: "disk checks" });
  });

  it("cancels my pending request and undeploys after showing which books import the file", async () => {
    const posts: { url: string; body: Record<string, unknown> }[] = [];
    mount(posts);
    fireEvent.click(await screen.findByRole("checkbox", { name: "Select net" }));
    fireEvent.click(screen.getByRole("button", { name: "Cancel my requests (1)" }));
    fireEvent.click(screen.getByRole("button", { name: "Cancel requests" }));
    await waitFor(() => expect(posts.some((p) => p.url.endsWith("/api/deploy-requests/dr-9/cancel"))).toBe(true));
    fireEvent.click(screen.getByRole("checkbox", { name: "Select disk" }));
    fireEvent.click(await screen.findByRole("button", { name: "Undeploy (1)" }));
    expect(await screen.findByText(/imported by daily/)).toBeInTheDocument();
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Undeploy" }));
    await waitFor(() => expect(posts.filter((p) => p.url.endsWith("/undeploy")).map((p) => p.body)).toEqual([
      { names: ["disk"], dry_run: true },
      { names: ["disk"], force: false },
    ]));
  });
});
