// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { MeResponse } from "../../../api/types";
import { ToastProvider } from "../../../components/ui/Toast";
import { AiApprovals, aiActionYaml, flowActionYaml } from "./IncidentRulesPage";

const me = (permissions: string[]): MeResponse => ({
  username: "ada", role: "admin", roles: ["admin"], permissions, decide_max: "critical", csrf: "c", welcome_seen: true, vgent_port: 7800,
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("incident AI action", () => {
  it("writes the AI action with its Run as and no severity of its own", () => {
    expect(aiActionYaml("Fix the disk", "ops_ai")).toBe('    - ai: {guide: "Fix the disk", run_as: ops_ai}');
    expect(flowActionYaml("disk_triage", "ops_ai")).toBe("    - flow: {name: disk_triage, run_as: ops_ai}");
  });

  it("lists AI actions waiting for approval and lets an approver decide", async () => {
    const fetch = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      if (String(input) === "/api/incident-action-approvals") {
        return Response.json({ approvals: [{ id: 3, rule: "disk", kind: "flow", subject: "fix", run_as: "mcp:ops_ai", run_max: "major", status: "pending", requested_by: "kim", requested_ms: 1, decided_by: "" }] });
      }
      if (init?.method === "POST") return Response.json({ id: 3, status: "approved" });
      return Response.json({}, { status: 404 });
    });
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
    const { unmount } = render(<QueryClientProvider client={qc}><ToastProvider><AiApprovals me={me(["incident.view", "run.approve"])} /></ToastProvider></QueryClientProvider>);
    expect(await screen.findByText("mcp:ops_ai")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Approve" }));
    await screen.findByText("Rule action approved.");
    const post = fetch.mock.calls.find((c) => (c[1] as RequestInit | undefined)?.method === "POST")!;
    expect(String(post[0])).toBe("/api/incident-action-approvals/3/decide");
    expect(JSON.parse(String((post[1] as RequestInit).body))).toEqual({ approve: true, note: "" });
    unmount();
    const qc2 = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
    render(<QueryClientProvider client={qc2}><ToastProvider><AiApprovals me={me(["incident.view"])} /></ToastProvider></QueryClientProvider>);
    await screen.findByText("mcp:ops_ai");
    expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
  });
});
