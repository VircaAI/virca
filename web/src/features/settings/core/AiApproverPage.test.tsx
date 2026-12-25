// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { MeResponse } from "../../../api/types";
import { ToastProvider } from "../../../components/ui/Toast";
import { aiApproverText } from "../../decisions/AiApproverLabel";
import { normalizeDecisionItems } from "../../decisions/DecisionsInboxPage";
import { AiApproverPage, type AiApproverResponse } from "./AiApproverPage";

const me: MeResponse = {
  username: "ada", role: "admin", roles: ["admin"], permissions: ["settings.manage"], decide_max: "critical", csrf: "c", welcome_seen: true, vgent_port: 7800,
};

const data = (enabled = false): AiApproverResponse => ({
  config: { enabled, token: "boss_ai", scope: { tokens: [], roles: ["ai-operator"] }, timeout_min: 10, guide: "" },
  tokens: [
    { name: "boss_ai", role: "ai-supervisor", decide_max: "major", can_approve: true },
    { name: "ops_ai", role: "ai-operator", decide_max: null, can_approve: false },
  ],
  status: { queue_depth: 0, queue_capacity: 256, ai_enabled: true, consumer: { last_run_ms: 0, runs: 3, restarts: 0, last_error: "" } },
  recent: [{ approval_id: "abcdef123456", state: "escalated", reason: "critical is above the AI approver's decide_max (major)", updated_ms: 1, trace: "pilot/#traces?ref=abcdef123456" }],
  can_edit: true,
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("AI approver page", () => {
  it("shows the token's role facts, warns when it cannot approve, saves and switches on", async () => {
    const puts: unknown[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
      if (init?.method === "PUT") {
        puts.push(JSON.parse(String(init.body)));
        return Response.json(data(Boolean((JSON.parse(String(init.body)) as { enabled?: boolean }).enabled)));
      }
      return Response.json(data());
    });
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
    render(<QueryClientProvider client={qc}><ToastProvider><AiApproverPage me={me} /></ToastProvider></QueryClientProvider>);
    expect(await screen.findByTestId("aa-token-facts")).toHaveTextContent("decides up to major · holds run.approve");
    expect(screen.getByRole("region", { name: "Recent AI approver decisions" })).toHaveTextContent("escalated");
    fireEvent.change(screen.getByLabelText("Run as (MCP token)"), { target: { value: "ops_ai" } });
    expect(screen.getByTestId("aa-token-facts")).toHaveTextContent("this role cannot approve runs");
    fireEvent.change(screen.getByLabelText("Run as (MCP token)"), { target: { value: "boss_ai" } });
    fireEvent.change(screen.getByLabelText("Requesters: tokens"), { target: { value: "ops_ai, watcher" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(puts).toHaveLength(1));
    expect(puts[0]).toEqual({ token: "boss_ai", timeout_min: 10, guide: "", scope: { tokens: ["ops_ai", "watcher"], roles: ["ai-operator"] } });
    fireEvent.click(screen.getByRole("switch", { name: "AI approver enabled" }));
    await waitFor(() => expect(puts[1]).toEqual({ enabled: true }));
  });

  it("labels a decision decided or escalated by the AI approver", () => {
    expect(aiApproverText({ state: "approved", reason: "log cleanup", token: "boss_ai" })).toBe("Decided by AI approver (approved): log cleanup");
    expect(aiApproverText({ state: "escalated", reason: "the AI deferred: unsure", token: "boss_ai" })).toBe("Escalated by AI approver: the AI deferred: unsure");
    expect(aiApproverText(null)).toBeNull();
    const [item] = normalizeDecisionItems({
      approvals: [{
        id: "a1", kind: "book", name: "fix_disk", version: 1, host: "web1", params: {}, severity: "critical", requester: "mcp:ops_ai",
        via: "mcp", status: "pending", created_ms: 1, approver: "", self_approved: false, decided_ms: 0, note: "", target: "",
        assignees: ["kim"], assign_reason: "", deps: {}, purpose: "", stages: [], stage: 0,
        ai_approver: { state: "escalated", reason: "critical is above the AI approver's decide_max (major)", token: "boss_ai" },
      }],
    });
    expect(item.subtitle).toContain("Escalated by AI approver: critical is above");
  });
});
