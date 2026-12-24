// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { hostsQueryOptions } from "../../api/queries";
import { parseHash } from "../../router/hashRouter";
import { OverviewPage } from "./OverviewPage";

const hostname = "prod-ap-northeast-2-payment-ledger-worker-014.internal.example.org";
const hostId = "host-prod-east-order-processing-payments-f45a2e59";
const osName = "Red Hat Enterprise Linux Server for Compute Nodes";
const group = "production-payment-processing-asia-pacific-northeast";
const tag = "payments-platform-primary-replica";
const requester = "platform-operations@example.org";
const me = {
  username: "operator", role: "operator", roles: ["operator"], permissions: ["view", "run.approve", "deploy.decide", "host.inspect"],
  decide_max: "critical", csrf: "", welcome_seen: true, vgent_port: 7800,
};

function mount({ active = 45, pending = true, permissions = me.permissions, fetchHosts = false } = {}) {
  const client = new QueryClient({ defaultOptions: { queries: { staleTime: Infinity } } });
  client.setQueryData(["overview"], {
    waiting: pending
      ? { approvals_for_me: 4, deploy_requests_for_me: 11, open_function_requests: 1 }
      : { approvals_for_me: 0, deploy_requests_for_me: 0, open_function_requests: 0 },
    hosts: { active, total: 48, accepted: 46, pending: pending ? 2 : 0, lib_issues: pending ? 3 : 0 },
    groups: { total: 9 }, functions: { deployed: 29, files: 34 }, books: 18, flows: { total: 6 },
    people: { ai_tokens: 4 }, runs_24h: { ok: 142, failed: pending ? 5 : 0 },
    flow_runs_24h: 3, approval_free_max: "normal",
    recent_runs: [{ br_exid: "run-1", book: "os_check", hostname, status: "failed", requester, created_ms: 1 }],
  });
  if (!fetchHosts) {
    client.setQueryData(hostsQueryOptions.queryKey, Array.from({ length: Math.min(active, 9) }, (_, i) => ({
      virca_id: i ? `host-${i + 1}` : hostId,
      hostname: i ? `worker-${i + 1}` : hostname,
      active: true, connected: true, config_synced: true, state: "accepted", run_user: "vgent",
      action_group: group, tags: ["prod", "pci", tag], version: "0.1.0",
      os_name: osName, os_type: "linux", os_version: "9", os_arch: "x86_64",
      cores: 4, system_cpu: 1, self_cpu: 0, lib_state: "mismatch", lib_digest: "",
      hb_interval_sec: 5, hb_target_sec: 0, started_ms: 1, last_seen_ms: 2,
      config_version: 1, applied_version: 1,
    })));
  }
  render(
    <QueryClientProvider client={client}>
      <OverviewPage me={{ ...me, permissions }} route={parseHash("#overview")} />
    </QueryClientProvider>,
  );
}

afterEach(() => {
  window.history.replaceState(null, "", "/");
  vi.restoreAllMocks();
});

describe("Overview", () => {
  it("shows the original four KPI cards, fleet, recent runs and checklist in order", () => {
    mount();
    expect(screen.getByTestId("overview-page")).toHaveAttribute("data-page-layout", "dashboard");
    const page = within(screen.getByTestId("overview-page"));
    expect(page.getAllByRole("heading").map((h) => h.textContent))
      .toEqual(["Fleet Hosts", "Recent Runs", "Getting Started"]);
    expect(page.queryByText("Shared operations")).toBeNull();
    const cards = [
      ["waiting", "Waiting for you", "16", "#decisions"],
      ["hosts", "Active Hosts", "45 / 48", "#hosts"],
      ["runs", "Runs (24h)", "150", "#runs"],
      ["automation", "Approved Library", "29 deployed", "#functions"],
    ];
    const counters = page.getAllByTestId(/^kpi-/);
    expect(counters).toHaveLength(cards.length);
    cards.forEach(([id, label, value, href], i) => {
      expect(counters[i]).toBe(page.getByTestId(`kpi-${id}`));
      expect(counters[i]).toHaveTextContent(value);
      expect(counters[i].closest("a")).toHaveAttribute("href", href);
      expect(counters[i].closest("a")).toContainElement(page.getByText(label));
    });
    expect(page.getByText("4 approvals · 11 deploys · 1 requests")).toBeVisible();
    expect(page.getByText(/5 failed/)).toBeVisible();
    expect(page.getByText("18 books · 6 workflows · 34 files")).toBeVisible();
  });

  it("keeps the inbox and inspect links unavailable to a viewer while retaining allowed routes", () => {
    mount({ permissions: ["view"] });
    const waiting = screen.getByTestId("kpi-waiting");
    expect(waiting).toHaveTextContent("16");
    expect(waiting.closest("a,button")).toBeNull();
    fireEvent.click(waiting);
    expect(screen.queryByRole("link", { name: hostname })).toBeNull();
    fireEvent.click(screen.getByText(hostId));
    expect(window.location.hash).toBe("");
    expect(screen.getByTestId("kpi-hosts").closest("a")).toHaveAttribute("href", "#hosts");
    expect(screen.queryByText("Let ActionBooks ask AI (optional)")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Manage hosts" }));
    expect(window.location.hash).toBe("#hosts");
  });

  it.each(["run.approve", "deploy.decide", "settings.manage"])("links the waiting card to the inbox for %s", (permission) => {
    mount({ permissions: ["view", permission] });
    expect(screen.getByRole("link", { name: /Waiting for you/ })).toHaveAttribute("href", "#decisions");
  });

  it("shows limited access without fetching hosts or presenting dashboard actions without view", () => {
    const fetch = vi.spyOn(globalThis, "fetch").mockResolvedValue(Response.json([]));
    mount({ permissions: ["settings.manage"], fetchHosts: true });
    expect(screen.getByText("Limited overview access")).toBeVisible();
    expect(screen.queryByTestId("overview-page")).toBeNull();
    expect(fetch).not.toHaveBeenCalled();
  });

  it("distinguishes failed host loading from an empty fleet and retries", async () => {
    const fetch = vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(Response.json({ error: "Fleet unavailable" }, { status: 503 }))
      .mockResolvedValueOnce(Response.json([]));
    mount({ fetchHosts: true });
    expect(await screen.findByRole("alert")).toHaveTextContent("Could not load hosts: Fleet unavailable");
    expect(screen.queryByText(/No hosts connected/)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText(/No hosts connected/)).toBeVisible();
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it("limits Fleet Hosts to eight rows and retains full values for long names and metadata", () => {
    mount();
    const fleet = within(screen.getByTestId("overview-fleet-card"));
    expect(fleet.getByText("45 active")).toBeVisible();
    expect(fleet.getByText("2 pending accept")).toBeVisible();
    expect(fleet.getByText("3 lib issues")).toBeVisible();
    expect(fleet.getAllByRole("columnheader").map((cell) => cell.textContent))
      .toEqual(["Host", "Status", "OS", "Group / Tags", "CPU", "Library", "Last seen"]);
    expect(fleet.getAllByRole("row")).toHaveLength(9);
    expect(fleet.queryByText("worker-9")).toBeNull();
    const row = within(fleet.getAllByRole("row")[1]);
    expect(row.getByTitle(`${osName} / x86_64`).closest("td")).not.toHaveClass("text-xs");
    expect(row.getAllByRole("cell").at(-1)).toHaveClass("text-xs");
    for (const text of [hostname, hostId, `${osName} / x86_64`, group, tag]) {
      expect(row.getByTitle(text)).toHaveTextContent(text);
    }
    expect(row.getByRole("link", { name: hostname })).toHaveAttribute("href", `#hosts/inspect/${hostId}`);
    expect(row.getByText("25.0%")).toBeVisible();
    expect(row.getByText("mismatch")).toBeVisible();
    expect(fleet.getByRole("region", { name: "Fleet hosts" })).toHaveAttribute("tabindex", "0");
  });

  it("shows the five recent run columns with the full host and requester and a link to the run", () => {
    mount();
    const region = screen.getByRole("region", { name: "Recent runs" });
    expect(region).toHaveAttribute("tabindex", "0");
    const runs = within(region);
    expect(runs.getAllByRole("columnheader").map((cell) => cell.textContent))
      .toEqual(["Book", "Host", "Status", "Requester", "When"]);
    const [book, host, , requestedBy, when] = runs.getAllByRole("cell");
    for (const cell of [book, host, requestedBy]) expect(cell).not.toHaveClass("text-xs");
    expect(when).toHaveClass("text-xs");
    expect(runs.getByTitle(hostname)).toHaveTextContent(hostname);
    expect(runs.getByTitle(requester)).toHaveTextContent(requester);
    expect(runs.getByRole("link", { name: "os_check" })).toHaveAttribute("href", "#runs/exec/run-1");
    expect(runs.getByText("failed")).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "View all" }));
    expect(window.location.hash).toBe("#runs");
  });

  it("keeps all five setup steps visible and navigable with view permission", () => {
    mount({ permissions: ["view"] });
    const setup = within(screen.getByRole("region", { name: "Getting Started" }));
    const guide = setup.getByRole("button", { name: "Guide" });
    const steps = setup.getAllByRole("button").filter((button) => button !== guide);
    const targets = ["#hosts", "#groups", "#functions", "#books", "#help/start"];
    expect(steps).toHaveLength(targets.length);
    steps.forEach((step, i) => {
      expect(step).toBeVisible();
      fireEvent.click(step);
      expect(window.location.hash).toBe(targets[i]);
    });
    expect(setup.getByRole("heading").closest("details")).toBeNull();
  });

  it("adds a sixth setup step, opening the VPILOT console, for people who may open it", () => {
    const assign = vi.fn();
    vi.stubGlobal("location", { ...window.location, assign, hash: window.location.hash });
    mount({ permissions: ["view", "pilot.view"] });
    const setup = within(screen.getByRole("region", { name: "Getting Started" }));
    expect(setup.getAllByRole("button", { name: /Completed|To do/ })).toHaveLength(6);
    fireEvent.click(setup.getByRole("button", { name: /Let ActionBooks ask AI/ }));
    expect(assign).toHaveBeenCalledWith("/pilot/#settings");
    vi.unstubAllGlobals();
    fireEvent.click(setup.getByRole("button", { name: "Guide" }));
    expect(window.location.hash).toBe("#help/start");
  });

  it("shows zero waiting, accepted hosts and the empty fleet message when there is no activity", () => {
    mount({ active: 0, pending: false });
    expect(screen.getByTestId("kpi-waiting")).toHaveTextContent("0");
    expect(screen.getByText("46 accepted")).toBeVisible();
    expect(screen.queryByText(/pending accept/)).toBeNull();
    expect(screen.getByText(/No hosts connected/)).toBeVisible();
    expect(screen.getByText("Connect at least one host (vgent)")).toBeVisible();
  });
});
