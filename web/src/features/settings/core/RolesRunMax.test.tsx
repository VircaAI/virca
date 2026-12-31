// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { MeResponse } from "../../../api/types";
import { ToastProvider } from "../../../components/ui/Toast";
import { capabilities } from "../../schedules/RunAsFields";
import type { RolesResponse } from "../../users/ApproverDialog";
import { RolesPage } from "./RolesPage";

const me: MeResponse = {
  username: "ada", role: "admin", roles: ["admin"], permissions: ["roles.manage"], level: "critical", csrf: "c", welcome_seen: true, vgent_port: 7800,
};

const roles: RolesResponse = {
  roles: [
    { name: "ai-operator", description: "AI", permissions: ["view", "run.execute", "incident.resolve"], run_max: "minor", builtin: true, holders: [] },
    { name: "viewer", description: "Looks", permissions: ["view"], run_max: "", builtin: true, holders: [] },
    { name: "ops", description: "Ops", permissions: ["view", "run.execute"], run_max: "critical", builtin: false, holders: [],
      group_limits: [{ action_group: "prod", level: "normal" }] },
  ],
  permissions: [{ key: "view", area: "Look", description: "", ceiling: false, web_only: false }],
};

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("role level", () => {
  it("is shown with its per-group levels and edited, both the default and the group levels", async () => {
    const fetch = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) =>
      init?.method === "PUT"
        ? Response.json({})
        : String(input).includes("/api/groups")
          ? Response.json({ groups: [{ name: "prod", os: "linux" }, { name: "dev", os: "linux" }] })
          : Response.json(roles),
    );
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
    render(<QueryClientProvider client={qc}><ToastProvider><RolesPage me={me} /></ToastProvider></QueryClientProvider>);
    await screen.findByTestId("role-level-ops");
    // The card reads in the order it applies: group levels first, then everywhere else.
    expect(screen.getByTestId("role-level-ops")).toHaveTextContent(/^Level:prod normal·everywhere else critical$/);
    expect(screen.getByTestId("role-level-ai-operator")).toHaveTextContent(/^Level:minor$/);
    fireEvent.click(screen.getAllByRole("button", { name: /Edit/ }).at(-1)!);
    const select = screen.getByLabelText("Level everywhere else");
    expect(select).toHaveValue("critical");
    fireEvent.change(select, { target: { value: "warning" } });
    fireEvent.click(screen.getByRole("button", { name: "Add a group level" }));
    await waitFor(() => expect(screen.getByLabelText("Action group 2")).toBeInTheDocument());
    fireEvent.change(screen.getByLabelText("Action group 2"), { target: { value: "dev" } });
    fireEvent.change(screen.getByLabelText("Level for group 2"), { target: { value: "major" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(fetch.mock.calls.filter((c) => (c[1] as RequestInit | undefined)?.method === "PUT").length).toBe(2));
    const puts = fetch.mock.calls.filter((c) => (c[1] as RequestInit | undefined)?.method === "PUT");
    expect(String(puts[0][0])).toBe("/api/roles/ops");
    expect(JSON.parse(String((puts[0][1] as RequestInit).body))).toMatchObject({ run_max: "warning" });
    expect(String(puts[1][0])).toBe("/api/roles/ops/group-limits");
    expect(JSON.parse(String((puts[1][1] as RequestInit).body))).toEqual({
      limits: [{ action_group: "prod", level: "normal" }, { action_group: "dev", level: "major" }],
    });
  });

  it("lists group levels first, then the default last, with arrows against the default", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) =>
      String(input).includes("/api/groups")
        ? Response.json({ groups: [{ name: "prod", os: "linux" }, { name: "dev", os: "linux" }] })
        : Response.json(roles),
    );
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
    render(<QueryClientProvider client={qc}><ToastProvider><RolesPage me={me} /></ToastProvider></QueryClientProvider>);
    await screen.findByTestId("role-level-ops");
    fireEvent.click(screen.getAllByRole("button", { name: /Edit/ }).at(-1)!);
    const table = screen.getByTestId("role-level-table");
    expect(table).toHaveTextContent("The first row that matches applies");
    const rows = Array.from(table.querySelectorAll("tr[data-testid^='level-row']")).map((r) => r.getAttribute("data-testid"));
    expect(rows).toEqual(["level-row-0", "level-row-default"]);
    expect(screen.getByTestId("level-row-default")).toHaveTextContent("Everywhere else (default)");
    expect(screen.getByTestId("level-row-default")).toHaveTextContent("including hosts outside any group");
    expect(screen.queryByRole("button", { name: /Remove.*default/ })).toBeNull();
    // prod normal is below the default (critical).
    expect(screen.getByTestId("level-dir-0")).toContainElement(screen.getByLabelText("below the default"));
    // Lower the default to minor (prod normal stays below: normal ranks lowest); dev major is above it.
    fireEvent.change(screen.getByLabelText("Level everywhere else"), { target: { value: "minor" } });
    fireEvent.click(screen.getByRole("button", { name: "Add a group level" }));
    fireEvent.change(screen.getByLabelText("Action group 2"), { target: { value: "dev" } });
    fireEvent.change(screen.getByLabelText("Level for group 2"), { target: { value: "major" } });
    expect(screen.getByTestId("level-dir-1")).toHaveTextContent("↑");
    const order = Array.from(table.querySelectorAll("tr[data-testid^='level-row']")).map((r) => r.getAttribute("data-testid"));
    expect(order).toEqual(["level-row-0", "level-row-1", "level-row-default"]);
  });

  it("warns on a group row when a holder also holds another role with a higher level there", async () => {
    const shared: RolesResponse = {
      ...roles,
      roles: [
        ...roles.roles.map((r) => (r.name === "ops" ? { ...r, holders: ["superman"] } : r)),
        { name: "supervisor", description: "", permissions: ["view"], run_max: "major", builtin: true, holders: ["superman"] },
        { name: "sleepy", description: "", permissions: ["view"], run_max: "critical", builtin: false, holders: ["superman"], enabled: false, off: true },
      ],
    };
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) =>
      String(input).includes("/api/groups")
        ? Response.json({ groups: [{ name: "prod", os: "linux" }] })
        : Response.json(shared),
    );
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
    render(<QueryClientProvider client={qc}><ToastProvider><RolesPage me={me} /></ToastProvider></QueryClientProvider>);
    await screen.findByTestId("role-level-ops");
    fireEvent.click(screen.getAllByRole("button", { name: /Edit/ })[2]);
    // A turned-off role does not count.
    expect(screen.getByTestId("level-warn-0")).toHaveTextContent(/^superman also holds supervisor: major applies on prod$/);
    // Raised to critical on prod, nothing higher applies: no warning.
    fireEvent.change(screen.getByLabelText("Level for group 1"), { target: { value: "critical" } });
    expect(screen.queryByTestId("level-warn-0")).toBeNull();
  });

  it("turns a role off, shows Off, and turns it on again", async () => {
    const offRoles: RolesResponse = {
      ...roles,
      roles: roles.roles.map((r) => (r.name === "viewer" ? { ...r, enabled: false, off: true } : r)),
    };
    const fetch = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) =>
      init?.method === "PUT"
        ? Response.json({})
        : String(input).includes("/api/groups")
          ? Response.json({ groups: [] })
          : String(input).includes("/off-impact")
            ? Response.json({ holders: ["kim"], schedules: [{ name: "nightly", runs_as: "kim" }], approvers: [{ approver: "kim", of: "op" }] })
            : Response.json(offRoles),
    );
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
    render(<QueryClientProvider client={qc}><ToastProvider><RolesPage me={me} /></ToastProvider></QueryClientProvider>);
    expect(await screen.findByTestId("role-off-viewer")).toHaveTextContent("Off");
    const enabledCall = (role: string) => fetch.mock.calls.find((c) => String(c[0]) === `/api/roles/${role}/enabled`);
    // ops: on -> off.
    fireEvent.click(screen.getAllByRole("button", { name: /Edit/ }).at(-1)!);
    expect(screen.queryByLabelText("Off until")).toBeNull();
    fireEvent.click(screen.getByRole("switch", { name: "Enabled" }));
    // Turning off cannot be cleaned up first: what it affects is shown before saving.
    expect(await screen.findByTestId("role-off-impact")).toHaveTextContent("nightly (as kim)");
    expect(screen.getByTestId("role-off-impact")).toHaveTextContent("kim for op");
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(enabledCall("ops")).toBeTruthy());
    expect(JSON.parse(String((enabledCall("ops")![1] as RequestInit).body))).toEqual({ enabled: false });
    // viewer: off -> on.
    fireEvent.click(screen.getAllByRole("button", { name: /Edit/ })[1]);
    expect(screen.getByRole("switch", { name: "Enabled" })).toHaveAttribute("aria-checked", "false");
    fireEvent.click(screen.getByRole("switch", { name: "Enabled" }));
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(enabledCall("viewer")).toBeTruthy());
    expect(JSON.parse(String((enabledCall("viewer")![1] as RequestInit).body))).toEqual({ enabled: true });
  });

  it("summarizes a Run-as token by its level; nothing is approved", () => {
    expect(capabilities("ai-operator", roles)).toMatchObject({
      text: "ai-operator · level minor · authoring ✗ · approvals ✗ · reviews ✗ · incident close ✓",
      canRun: true,
      needsApproval: false,
      risky: [],
    });
    // Reviewing flows is its own mark, and a warning for an unattended Run as.
    const withReview = { ...roles, roles: [...roles.roles, { name: "reviewer", description: "", permissions: ["view", "run.execute", "flow.review"], run_max: "minor", builtin: false, holders: [] }] };
    expect(capabilities("reviewer", withReview)).toMatchObject({ risky: ["flow.review"] });
    expect(capabilities("reviewer", withReview).text).toContain("approvals ✗ · reviews ✓");
    expect(capabilities("viewer", roles)).toMatchObject({ canRun: false, needsApproval: false });
    expect(capabilities("viewer", roles).text).toContain("runs ✗");
  });
});
