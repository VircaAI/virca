// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { MeResponse } from "../../api/types";
import { ROUTE_ARCHETYPES, ROUTE_COMPONENTS } from "../../router/routes";
import { AppShell } from "./AppShell";
import { Sidebar } from "./Sidebar";
import { SubNav } from "./SubNav";
import { Topbar } from "./Topbar";

function makeMe(role: string, permissions: string[]): MeResponse {
  return {
    username: role,
    role,
    roles: [role],
    permissions,
    level: "low",
    csrf: "tok",
    welcome_seen: true, vgent_port: 7800,
  };
}

describe("SubNav", () => {
  it("keeps the topic list flat when changing selection", () => {
    const groups = [{ group: "Topics", items: [{ key: "one", label: "One" }, { key: "two", label: "Two" }] }];
    const view = (current: string) => (
      <SubNav label="Help topics" base="help" current={current} groups={groups} />
    );
    const { rerender } = render(view("one"));
    const one = screen.getByRole("button", { name: "One" });
    const two = screen.getByRole("button", { name: "Two" });
    expect(one.nextElementSibling).toBe(two);
    expect(one).toHaveAttribute("aria-current", "page");
    rerender(view("two"));
    expect(one).not.toHaveAttribute("aria-current");
    expect(two).toHaveAttribute("aria-current", "page");
  });

  it("keeps the selected item and routes a wrapped label by key", () => {
    const original = window.location.href;
    try {
      const items = [
        { key: "start", label: "Getting started" },
        { key: "actionbook", label: "Host Books (ActionBook .book)" },
      ];
      render(<SubNav label="Help topics" base="help" current="start" groups={[{ group: "Write", items }]} />);
      expect(screen.getByRole("button", { name: items[0].label })).toHaveAttribute("aria-current", "page");
      fireEvent.click(screen.getByRole("button", { name: items[1].label }));
      expect(window.location.hash).toBe("#help/actionbook");
    } finally {
      window.history.replaceState(null, "", original);
    }
  });
});

describe("Sidebar & Topbar", () => {
  it("renders the full admin navigation in order with Operations, Automation and Admin headings", () => {
    window.localStorage.clear();
    render(
      <Sidebar
        me={makeMe("admin", ["view", "page.view", "incident.view", "deploy.decide", "users.manage", "tokens.manage", "audit.read", "log.read", "db.manage"])}
        activeView="decisions"
        pendingApprovals={0}
        pendingRequests={0}
      />,
    );
    const nav = screen.getByRole("navigation");
    const entries = () => Array.from(nav.querySelectorAll("[data-pillar] > div, a[data-view], button[data-group]"), (e) => e.textContent);
    expect(entries()).toEqual([
      "Overview", "Hosts", "Approvals", "Requests",
      "Operations", "Ask", "Incidents", "Reports",
      "Automation", "Runs", "Schedules", "Action Logs", "Library",
      "Admin", "MCP", "Users", "Incident agent", "Incident guide", "Execution rules", "Settings", "Logs", "DB Explorer",
    ]);
    // Library opens to the authoring pages.
    fireEvent.click(screen.getByRole("button", { name: "Library" }));
    expect(entries().slice(12, 17)).toEqual(["Library", "Action Groups", "Host Functions", "Host Books", "Workflows"]);
    fireEvent.click(screen.getByRole("button", { name: "Library" }));
    // Logs opens to its pages, and stays open on the next render.
    fireEvent.click(screen.getByRole("button", { name: "Logs" }));
    expect(entries().slice(-5)).toEqual(["Logs", "Audit Log", "Server Log", "VGENT Log", "DB Explorer"]);
    expect(screen.getByRole("button", { name: "Logs" })).toHaveAttribute("aria-expanded", "true");
    expect(window.localStorage.getItem("virca.sidebar.groups")).toBe('{"Library":false,"Logs":true}');
    fireEvent.click(screen.getByRole("button", { name: "Logs" }));
    expect(screen.queryByRole("link", { name: "Server Log" })).toBeNull();
    expect(nav.querySelector('[aria-current="page"]')).toHaveAttribute("href", "#approvals");
    expect(screen.queryByTestId("sidebar-pending-approvals")).toBeNull();
    expect(screen.queryByTestId("sidebar-pending-requests")).toBeNull();
  });

  it("shows Reports only with page.view", () => {
    const { rerender } = render(<Sidebar me={makeMe("looks", ["view"])} activeView="overview" pendingApprovals={0} pendingRequests={0} />);
    expect(screen.queryByRole("link", { name: "Reports" })).toBeNull();
    rerender(<Sidebar me={makeMe("viewer", ["view", "page.view"])} activeView="overview" pendingApprovals={0} pendingRequests={0} />);
    expect(screen.getByRole("link", { name: "Reports" })).toBeInTheDocument();
  });

  it("opens the VPILOT console in its own tab, only for pilot.view", () => {
    const { rerender } = render(<Sidebar me={makeMe("viewer", ["view"])} activeView="overview" pendingApprovals={0} pendingRequests={0} />);
    expect(screen.queryByTestId("pilot-link")).toBeNull();
    rerender(<Sidebar me={makeMe("admin", ["view", "pilot.view"])} activeView="overview" pendingApprovals={0} pendingRequests={0} />);
    const link = screen.getByTestId("pilot-link");
    expect(link).toHaveAttribute("href", "/pilot/#settings");
    expect(link).toHaveAttribute("target", "vpilot");
  });

  it("lists Approver chain as a plain Admin item, by permission", () => {
    const { rerender } = render(
      <Sidebar me={makeMe("admin", ["view", "approvers.manage"])} activeView="chain" pendingApprovals={0} pendingRequests={0} />,
    );
    expect(screen.getByRole("link", { name: "Approver chain" })).toHaveAttribute("aria-current", "page");
    expect(screen.queryByRole("link", { name: "Approval lines" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Approvals setup" })).toBeNull();
    rerender(<Sidebar me={makeMe("custom", ["view"])} activeView="overview" pendingApprovals={0} pendingRequests={0} />);
    expect(screen.queryByRole("link", { name: "Approver chain" })).toBeNull();
  });

  it("keeps the footer on one compact row of labelled icon links and the account", () => {
    render(<Sidebar me={makeMe("admin", ["view", "pilot.view"])} activeView="help" pendingApprovals={0} pendingRequests={0} />);
    const footer = screen.getByTestId("sidebar-footer");
    expect(within(footer).getByRole("link", { name: "VPILOT console (opens in a new tab)" })).toBeInTheDocument();
    expect(within(footer).getByRole("link", { name: "Help" })).toHaveAttribute("aria-current", "page");
    expect(within(footer).getByRole("link", { name: "About" })).toHaveAttribute("href", "#about");
    expect(within(footer).getByRole("button", { name: /^Account: / })).toBeInTheDocument();
    // One row: no separate VPILOT block or Help/About bar above it.
    expect(footer.children).toHaveLength(4);
    // Each icon link has a visible tooltip (shown on hover and focus) with the same label.
    expect(within(footer).getAllByRole("tooltip", { hidden: true }).map((t) => t.textContent)).toEqual([
      "VPILOT console (opens in a new tab)",
      "Help",
      "About",
    ]);
  });

  it("folds a section and opens it again for a page inside it", () => {
    window.localStorage.clear();
    const me = makeMe("admin", ["view", "log.read"]);
    const { rerender } = render(<Sidebar me={me} activeView="overview" pendingApprovals={0} pendingRequests={0} />);
    fireEvent.click(screen.getByRole("button", { name: "Automation" }));
    expect(screen.getByRole("button", { name: "Automation" })).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByRole("link", { name: "Runs" })).toBeNull();
    expect(window.localStorage.getItem("virca.sidebar.groups")).toBe('{"section:automation":false}');
    rerender(<Sidebar me={me} activeView="runs" pendingApprovals={0} pendingRequests={0} />);
    expect(screen.getByRole("link", { name: "Runs" })).toHaveAttribute("aria-current", "page");
  });

  it("shows the real server version, not a hardcoded one", async () => {
    const spy = vi.spyOn(globalThis, "fetch").mockImplementation(async () => Response.json({ vserv: { version: "0.2.0" } }));
    render(<Sidebar me={makeMe("admin", ["view"])} activeView="overview" pendingApprovals={0} pendingRequests={0} />);
    expect(await screen.findByText("v0.2.0")).toBeInTheDocument();
    expect(screen.queryByText("v0.1")).toBeNull();
    spy.mockRestore();
  });

  it("opens the Logs group while one of its pages is shown", () => {
    window.localStorage.clear();
    render(<Sidebar me={makeMe("admin", ["view", "log.read"])} activeView="vgent-log" pendingApprovals={0} pendingRequests={0} />);
    expect(screen.getByRole("button", { name: "Logs" })).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByRole("link", { name: "VGENT Log" })).toHaveAttribute("aria-current", "page");
    // It still closes while on that page.
    fireEvent.click(screen.getByRole("button", { name: "Logs" }));
    expect(screen.getByRole("button", { name: "Logs" })).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByRole("link", { name: "VGENT Log" })).toBeNull();
  });

  it("hides restricted links and empty sections for viewers", () => {
    render(
      <Sidebar
        me={makeMe("viewer", ["view", "notify.self"])}
        activeView="overview"
        pendingApprovals={2}
        pendingRequests={3}
      />,
    );
    expect(screen.getByText("Automation")).toBeInTheDocument();
    for (const label of ["Approvals", "Requests", "Incidents", "Admin", "MCP", "Users", "Settings", "Logs", "Audit Log"]) {
      expect(screen.queryByText(label)).toBeNull();
    }
  });

  it("shows operators separate pending counts without Admin", () => {
    render(
      <Sidebar
        me={makeMe("operator", ["view", "run.execute", "book.write", "function.write"])}
        activeView="requests"
        pendingApprovals={2}
        pendingRequests={3}
      />,
    );
    for (const [view, count] of [["approvals", "2"], ["requests", "3"]]) {
      const badge = screen.getByTestId(`sidebar-pending-${view}`);
      expect(badge).toHaveTextContent(count);
      expect(badge).toHaveClass("text-[var(--major-orange)]");
      expect(badge.closest("a")).toHaveAttribute("href", `#${view}`);
    }
    expect(screen.getByRole("link", { name: /Requests/ })).toHaveAttribute("aria-current", "page");
    expect(screen.queryByText("Admin")).toBeNull();
  });

  it("shows Approvals and Settings for a chain manager and replaces denied deep links", async () => {
    window.history.replaceState(null, "", "#users");
    const before = window.history.length;
    render(
      <QueryClientProvider client={new QueryClient()}>
        <AppShell me={makeMe("manager", ["approvers.manage", "settings.propose"])} onLogout={async () => {}} />
      </QueryClientProvider>,
    );
    expect(screen.getByText("Approvals")).toBeInTheDocument();
    expect(screen.getByText("Settings")).toBeInTheDocument();
    expect(screen.queryByText("Users")).toBeNull();
    await waitFor(() => expect(window.location.hash).toBe("#overview"));
    expect(window.history.length).toBe(before);
  });

  it("toggles light/dark theme and persists it to localStorage", () => {
    window.localStorage.clear();
    document.documentElement.dataset.theme = "light";
    const qc = new QueryClient();
    render(
      <QueryClientProvider client={qc}>
        <Topbar me={makeMe("viewer", ["view"])} title="Overview" onLogout={vi.fn()} />
      </QueryClientProvider>,
    );

    const btn = screen.getByTestId("theme-toggle");
    fireEvent.click(btn);
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(window.localStorage.getItem("virca.theme")).toBe("dark");

    fireEvent.click(btn);
    expect(document.documentElement.dataset.theme).toBe("light");
    expect(window.localStorage.getItem("virca.theme")).toBe("light");
  });
});

it("assigns a layout to every route including the combined inbox", () => {
  expect(Object.keys(ROUTE_COMPONENTS)).toHaveLength(33);
  expect(Object.keys(ROUTE_ARCHETYPES).sort()).toEqual(Object.keys(ROUTE_COMPONENTS).sort());
  expect(Object.keys(ROUTE_ARCHETYPES).filter((key) => Reflect.get(ROUTE_ARCHETYPES, key) === "workspace"))
    .toEqual(["approvals", "requests", "decisions"]);
});
