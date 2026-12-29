// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { ReactElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ActionGroupRecord, MeResponse } from "../../api/types";
import { ToastProvider } from "../../components/ui/Toast";
import { parseHash } from "../../router/hashRouter";
import { ActionGroupsPage } from "./ActionGroupsPage";
import { HostInspectPage } from "./HostInspectPage";
import { HostsPage, type HostViewRecord } from "./HostsPage";

const ADMIN_ME: MeResponse = {
  username: "admin",
  role: "admin",
  roles: ["admin"],
  permissions: ["view", "host.accept", "host.remove", "host.tags", "host.move", "host.inspect", "group.manage", "function.undeploy"],
  level: "critical",
  csrf: "csrf-test",
  welcome_seen: true, vgent_port: 7800,
};

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function renderWithProviders(ui: ReactElement) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <ToastProvider>{ui}</ToastProvider>
    </QueryClientProvider>,
  );
}

const SAMPLE_HOSTS: HostViewRecord[] = [
  {
    virca_id: "vid-active-1",
    hostname: "web-01",
    run_user: "svc-agent",
    os_type: "linux",
    os_name: "Ubuntu",
    os_version: "24.04",
    os_arch: "amd64",
    version: "0.2.0",
    action_group: "web-prod",
    tags: ["env:prod"],
    cores: 4,
    state: "accepted",
    hb_interval_sec: 10,
    hb_target_sec: 0,
    started_ms: Date.now() - 3_600_000,
    last_seen_ms: Date.now() - 2_000,
    system_cpu: 0.4,
    self_cpu: 0.02,
    config_version: 2,
    applied_version: 2,
    lib_digest: "abc",
    lib_state: "ok",
    active: true,
    connected: true,
    config_synced: true,
  },
  {
    virca_id: "vid-stale-2",
    run_user: "",
    hostname: "old-node-02",
    os_type: "linux",
    os_name: "Ubuntu",
    os_version: "22.04",
    os_arch: "amd64",
    version: "0.1.9",
    action_group: "web-prod",
    tags: [],
    cores: 2,
    state: "accepted",
    hb_interval_sec: 10,
    hb_target_sec: 0,
    started_ms: Date.now() - 86_400_000,
    last_seen_ms: Date.now() - 7_200_000,
    system_cpu: 0,
    self_cpu: 0,
    config_version: 1,
    applied_version: 1,
    lib_digest: "",
    lib_state: "",
    active: false,
    connected: false,
    config_synced: true,
  },
];

const SAMPLE_GROUPS: ActionGroupRecord[] = [
  {
    name: "web-prod",
    os: "linux",
    description: "Production web tier",
    tags: ["env=prod", "team=web"],
    created_by: "admin",
    created_ms: Date.now() - 86_400_000,
    updated_ms: Date.now() - 3_600_000,
    hosts: [
      {
        id: "vid-active-1",
        hostname: "web-01",
        os: "linux",
        lib_state: "ok",
        connected: true,
        tags: ["env:prod"],
        os_mismatch: false,
      },
    ],
    functions: [
      { action_group: "web-prod", name: "sys", os: "linux", version: 2 },
      { action_group: "web-prod", name: "net", os: "linux", version: 1 },
    ],
  },
  {
    name: "empty-darwin",
    os: "darwin",
    description: "Unused macOS group",
    tags: [],
    created_by: "admin",
    created_ms: Date.now() - 50_000,
    updated_ms: Date.now() - 50_000,
    hosts: [],
    functions: [],
  },
];

describe("Fleet Pages (Hosts, HostInspect, ActionGroups)", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it("HostsPage opens remove-inactive dialog and calls POST /api/hosts/remove-inactive", async () => {
    const calls: Array<{ url: string; method: string }> = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method || "GET";
      calls.push({ url, method });
      if (url === "/api/hosts") return jsonResponse(SAMPLE_HOSTS);
      if (url === "/api/hosts/remove-inactive" && method === "POST") {
        return jsonResponse({ removed: 1, hostnames: ["old-node-02"] });
      }
      return jsonResponse({}, 200);
    });
    vi.stubGlobal("fetch", fetchMock);

    renderWithProviders(<HostsPage me={ADMIN_ME} route={parseHash("#hosts")} />);

    const removeBtn = await screen.findByTestId("remove-inactive-btn");
    expect(screen.getByTitle("OS user vgent runs as")).toHaveTextContent("User");
    expect(screen.getByText("svc-agent")).toBeInTheDocument();
    expect(removeBtn).toHaveTextContent("Remove inactive (1)");

    fireEvent.click(removeBtn);
    expect(await screen.findByText(/Remove 1 inactive host\?/)).toBeInTheDocument();
    expect(screen.getAllByText("old-node-02").length).toBeGreaterThanOrEqual(2);

    const confirmBtn = screen.getByRole("button", { name: "Remove" });
    fireEvent.click(confirmBtn);

    await waitFor(() => {
      expect(calls.some((c) => c.url === "/api/hosts/remove-inactive" && c.method === "POST")).toBe(true);
    });
  });

  it("HostInspectPage switches INSPECT_KINDS tabs and queries POST /api/hosts/:id/inspect", async () => {
    const inspectPayloads: Array<{ kind: string }> = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === "/api/hosts") return jsonResponse(SAMPLE_HOSTS);
      if (url === "/api/hosts/vid-active-1/inspect" && init?.method === "POST") {
        const body = JSON.parse(String(init.body)) as { kind: string };
        inspectPayloads.push(body);
        if (body.kind === "usage") {
          return jsonResponse({
            host: { vid: "vid-active-1", hostname: "web-01", group: "web-prod" },
            result: {
              kind: "usage",
              ok: true,
              took_ms: 14,
              data: {
                cpu_pct: 12.5,
                cores: 4,
                load_avg: { "1m": 0.4, "5m": 0.3, "15m": 0.2 },
                memory: { used_kb: 2048000, total_kb: 8192000 },
                swap: { used_kb: 0, total_kb: 1024000 },
                sample_sec: 1,
                network: { rx_bytes_per_sec: 10240, tx_bytes_per_sec: 2048, interfaces: [] },
              },
            },
          });
        }
        return jsonResponse({
          host: { vid: "vid-active-1", hostname: "web-01", group: "web-prod" },
          result: {
            kind: body.kind,
            ok: true,
            took_ms: 9,
            data: [
              { pid: 101, user: "www-data", cpu_pct: 1.2, rss_kb: 20480, name: "nginx", cmd: "nginx -g daemon off;" },
            ],
          },
        });
      }
      return jsonResponse({}, 404);
    });
    vi.stubGlobal("fetch", fetchMock);

    renderWithProviders(<HostInspectPage me={ADMIN_ME} route={parseHash("#hosts/inspect/vid-active-1")} />);

    await waitFor(() => {
      expect(screen.getByText("12.5%")).toBeInTheDocument();
    });
    expect(screen.getByText("svc-agent").parentElement).toHaveTextContent(/Last seen.*User/);
    expect(screen.getByTestId("host-inspect-page")).toHaveAttribute("data-page-layout", "dashboard");
    expect(inspectPayloads[0]?.kind).toBe("usage");

    fireEvent.click(screen.getByTestId("inspect-tab-process.list"));
    await waitFor(() => {
      expect(screen.getByText("nginx")).toBeInTheDocument();
    });
    expect(screen.getByTestId("host-inspect-page")).toHaveAttribute("data-page-layout", "fluid");
    expect(inspectPayloads.some((p) => p.kind === "process.list")).toBe(true);
  });

  it("groups each distinct value once, keeps untagged hosts and surfaces a policy delete conflict", async () => {
    const groups = [{ ...SAMPLE_GROUPS[0], tags: ["role=web", "role=db", " role=web ", ""] }, SAMPLE_GROUPS[1]];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (_, init) =>
      init?.method === "DELETE"
        ? jsonResponse({ error: "approval lines use this group (prod); remove it there first" }, 409)
        : jsonResponse({ groups }),
    );
    renderWithProviders(<ActionGroupsPage me={ADMIN_ME} route={parseHash("#groups")} />);
    fireEvent.change(await screen.findByLabelText("Group by"), { target: { value: "role" } });
    expect(screen.getAllByTestId("group-row-web-prod")).toHaveLength(2);
    expect(screen.getAllByText("role=web")).toHaveLength(2);
    expect(screen.getByText(/role = db · 1 group · 1 host/)).toBeInTheDocument();
    expect(screen.getByText(/role = \(none\) · 1 group · 0 hosts/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Delete empty-darwin" }));
    fireEvent.click(await screen.findByRole("button", { name: "Delete" }));
    expect(await screen.findByText(/remove it there first/)).toBeInTheDocument();
  });
  it("keeps a created group when its base request fails and sends deduplicated tags", async () => {
    let body: unknown;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (_, init) => {
      if (init?.method === "POST") {
        body = JSON.parse(String(init.body));
        return jsonResponse({ base: { error: "base unavailable" } });
      }
      return jsonResponse({ groups: [] });
    });
    renderWithProviders(<ActionGroupsPage me={ADMIN_ME} route={parseHash("#groups")} />);
    fireEvent.click(screen.getByText("New group"));
    fireEvent.change(screen.getByLabelText(/Tags \(comma/), {
      target: { value: "team=Order, team=Order , ,role=API" },
    });
    expect(screen.getByLabelText("Name")).toHaveValue("order-api-linux");
    fireEvent.click(screen.getByRole("button", { name: /^Create/ }));
    expect(await screen.findByText(/Created group order-api-linux.*base unavailable/)).toBeInTheDocument();
    expect(body).toEqual({ name: "order-api-linux", os: "linux", tags: ["team=Order", "role=API"], description: "" });
  });

  it("ActionGroupsPage enforces OS lock on non-empty groups and shows undeploy dependency pre-check warning", async () => {
    const undeployCalls: Array<Record<string, unknown>> = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === "/api/action-groups") return jsonResponse({ groups: SAMPLE_GROUPS });
      if (url === "/api/action-groups/web-prod/undeploy" && init?.method === "POST") {
        const body = JSON.parse(String(init.body)) as Record<string, unknown>;
        undeployCalls.push(body);
        if (body.dry_run) {
          return jsonResponse({
            group: "web-prod",
            dry_run: true,
            removed: 0,
            files: [
              { name: "sys", os: "linux", version: 2, ok: false, used_by: ["restart_nginx", "health_check"] },
              { name: "net", os: "linux", version: 1, ok: true, used_by: [] },
            ],
          });
        }
        return jsonResponse({
          group: "web-prod",
          dry_run: false,
          removed: 1,
          files: [{ name: "sys", os: "linux", version: 2, ok: false, used_by: ["restart_nginx", "health_check"] }],
        });
      }
      return jsonResponse({}, 200);
    });
    vi.stubGlobal("fetch", fetchMock);

    renderWithProviders(<ActionGroupsPage me={ADMIN_ME} route={parseHash("#groups")} />);

    await waitFor(() => {
      expect(screen.getByTestId("group-row-web-prod")).toBeInTheDocument();
    });

    // 1. OS lock check on non-empty group
    fireEvent.click(screen.getByRole("button", { name: "Edit web-prod" }));
    expect(await screen.findByTestId("os-locked-hint")).toBeInTheDocument();
    expect(screen.getByLabelText("OS")).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));

    // 2. Undeploy dependency warning flow
    fireEvent.click(screen.getByTestId("undeploy-group-web-prod"));
    await waitFor(() => {
      expect(screen.getByTestId("undeploy-dependency-warning")).toBeInTheDocument();
    });
    expect(screen.getByTestId("dep-warning-sys")).toHaveTextContent("restart_nginx, health_check");

    // Dependent file checkbox is locked until force is checked
    const sysCheckbox = screen.getByLabelText("Select sys");
    expect(sysCheckbox).toBeDisabled();

    fireEvent.click(screen.getByTestId("undeploy-force-checkbox"));
    expect(sysCheckbox).not.toBeDisabled();

    fireEvent.click(sysCheckbox);
    fireEvent.click(screen.getByTestId("confirm-undeploy-btn"));

    await waitFor(() => {
      expect(undeployCalls).toEqual([{ dry_run: true }, { names: ["sys"], force: true }]);
    });
  });
});
