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
    { name: "ops", description: "Ops", permissions: ["view", "run.execute"], decide_max: "", run_max: "critical", builtin: false, holders: [] },
  ],
  permissions: [{ key: "view", area: "Look", description: "", ceiling: false, web_only: false }],
  approval_free_max: "normal",
};

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("role run ceiling", () => {
  it("is shown and edited next to decide_max", async () => {
    const fetch = vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) =>
      init?.method === "PUT" ? Response.json({}) : Response.json(roles),
    );
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
    render(<QueryClientProvider client={qc}><ToastProvider><RolesPage me={me} /></ToastProvider></QueryClientProvider>);
    expect((await screen.findAllByText("Runs up to:")).length).toBe(3);
    fireEvent.click(screen.getAllByRole("button", { name: /Edit/ }).at(-1)!);
    const select = screen.getByLabelText("Runs up to (ActionBooks and ActionFlows)");
    expect(select).toHaveValue("critical");
    fireEvent.change(select, { target: { value: "warning" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(fetch.mock.calls.some((c) => (c[1] as RequestInit | undefined)?.method === "PUT")).toBe(true));
    const put = fetch.mock.calls.find((c) => (c[1] as RequestInit | undefined)?.method === "PUT")!;
    expect(String(put[0])).toBe("/api/roles/ops");
    expect(JSON.parse(String((put[1] as RequestInit).body))).toMatchObject({ run_max: "warning" });
  });

  it("summarizes a Run-as token: runs up to its ceiling, and whether approval is needed", () => {
    expect(capabilities("ai-operator", roles)).toMatchObject({
      text: "ai-operator · runs up to minor · authoring ✗ · approvals ✗ · incident close ✓",
      canRun: true,
      needsApproval: true,
    });
    expect(capabilities("viewer", roles)).toMatchObject({ canRun: false, needsApproval: false });
    expect(capabilities("viewer", roles).text).toContain("runs ✗");
  });
});
