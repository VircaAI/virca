// SPDX-License-Identifier: AGPL-3.0-only

import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ToastProvider } from "../../components/ui/Toast";
import { AiActionPane, type AiActionApproval } from "./AiActionPane";
import { normalizeDecisionItems } from "./DecisionsInboxPage";

const pending: AiActionApproval = {
  id: 4, rule: "disk", kind: "ai", subject: "clean logs", run_as: "mcp:ops_ai", run_max: "major", status: "pending",
  requested_by: "kim", requested_ms: 5, decided_by: "", can_decide: true,
};

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("incident AI actions on the Approvals screen", () => {
  it("are decision items next to runs and deploys", () => {
    const items = normalizeDecisionItems({ aiActions: [pending, { ...pending, id: 5, status: "approved", can_decide: false }] });
    expect(items[0]).toMatchObject({ key: "ai_action:4", kind: "ai_action", isPending: true, canDecide: true, severity: "major" });
    expect(items[0].subtitle).toBe("as mcp:ops_ai · up to major");
    expect(items[1].isPending).toBe(false);
  });

  it("are approved from the inbox pane", async () => {
    const fetch = vi.spyOn(globalThis, "fetch").mockResolvedValue(Response.json({ id: 4, status: "approved" }));
    const done = vi.fn();
    render(<ToastProvider><AiActionPane a={pending} onMutated={done} /></ToastProvider>);
    fireEvent.click(screen.getByRole("button", { name: "Approve" }));
    await screen.findByText("Rule action approved.");
    expect(String(fetch.mock.calls[0][0])).toBe("/api/incident-action-approvals/4/decide");
    expect(done).toHaveBeenCalled();
    cleanup();
    render(<ToastProvider><AiActionPane a={{ ...pending, can_decide: false }} onMutated={done} /></ToastProvider>);
    expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
  });
});
