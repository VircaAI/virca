// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { MeResponse } from "../../../api/types";
import { ToastProvider } from "../../../components/ui/Toast";
import { capabilities } from "../../schedules/AiRunFields";
import type { RolesResponse } from "../../users/ApproverDialog";
import { RolesPage } from "./RolesPage";

const me: MeResponse = {
  username: "ada", role: "admin", roles: ["admin"], permissions: ["roles.manage"], decide_max: "critical", csrf: "c", welcome_seen: true, vgent_port: 7800,
};

const roles: RolesResponse = {
  roles: [
    { name: "ai-operator", description: "AI", permissions: ["view", "run.execute", "incident.resolve"], decide_max: "", run_max: "minor", builtin: true, holders: [] },
    { name: "viewer", description: "Looks", permissions: ["view"], decide_max: "", run_max: "", builtin: true, holders: [] },
    { name: "ops", description: "Ops", permissions: ["view", "run.execute"], decide_max: "critical", run_max: "critical", builtin: false, holders: [],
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
    expect((await screen.findAllByText("Level:")).length).toBe(3);
    expect(screen.getByText(/· prod:/)).toBeInTheDocument();
    fireEvent.click(screen.getAllByRole("button", { name: /Edit/ }).at(-1)!);
    const select = screen.getByLabelText("Level");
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

  it("summarizes a Run-as token: its level, and that a person approves it once", () => {
    expect(capabilities("ai-operator", roles)).toMatchObject({
      text: "ai-operator · level minor · authoring ✗ · approvals ✗ · incident close ✓",
      canRun: true,
      needsApproval: true,
    });
    expect(capabilities("viewer", roles)).toMatchObject({ canRun: false, needsApproval: false });
    expect(capabilities("viewer", roles).text).toContain("runs ✗");
  });
});
