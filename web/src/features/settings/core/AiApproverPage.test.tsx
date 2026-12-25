// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { MeResponse } from "../../../api/types";
import { ToastProvider } from "../../../components/ui/Toast";
import { aiApproverText } from "../../decisions/AiApproverLabel";
import { normalizeDecisionItems } from "../../decisions/DecisionsInboxPage";
import { AiApproverPage, DecisionHistory, hasSupervisorRole, type AiApproverResponse } from "./AiApproverPage";

const me: MeResponse = {
  username: "ada", role: "admin", roles: ["admin"], permissions: ["settings.manage"], decide_max: "critical", csrf: "c", welcome_seen: true, vgent_port: 7800,
};

const data = (enabled = false): AiApproverResponse => ({
  config: { enabled, token: "boss_ai" },
  policy: { scope: "task:approve_work", version: 1, content: "Approve log cleanup on web hosts.", by: "ada", ms: 1 },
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
  it("shows the token's role facts, offers only ai-supervisor tokens, saves and switches on", async () => {
    const puts: unknown[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      if (String(input).includes("/api/ai/prompts/overlays/")) {
        return Response.json({ versions: [{ scope: "task:approve_work", version: 1, content: "Approve log cleanup on web hosts.", sha256: "x", by: "ada", ms: 1, note: "" }] });
      }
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
    // Only ai-supervisor tokens are offered.
    expect(screen.queryByRole("option", { name: /ops_ai/ })).toBeNull();
    fireEvent.change(screen.getByLabelText("Run as (MCP token)"), { target: { value: "boss_ai" } });
    expect(screen.getByTestId("aa-where")).toHaveTextContent("where the approval line names this token");
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(puts).toHaveLength(1));
    expect(puts[0]).toEqual({ token: "boss_ai" });
    expect(await screen.findByLabelText(/Approval policy \(plain language/)).toHaveValue("Approve log cleanup on web hosts.");
    // An example appended into the policy editor (unsaved until Save).
    fireEvent.change(screen.getByLabelText("Search examples"), { target: { value: "No weekend changes" } });
    fireEvent.click(screen.getByRole("button", { name: "Append" }));
    expect(screen.getByLabelText(/Approval policy \(plain language/)).toHaveValue("Approve log cleanup on web hosts.\nDefer every request made on a weekend.");
    fireEvent.click(screen.getByRole("switch", { name: "AI approver enabled" }));
    await waitFor(() => expect(puts[1]).toEqual({ enabled: true }));
  });

  it("Decision history: summary, filters, the quoted policy line and Flag this decision", async () => {
    const calls: { url: string; body?: unknown }[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      calls.push({ url, body: init?.body ? JSON.parse(String(init.body)) : undefined });
      if (url.includes("/flag")) return Response.json({ flagged: "wrong" });
      return Response.json({
        rows: [{ approval_id: "abcdef123456", requester: "mcp:ops_ai", item: "book:fix_disk v1", decision: "approve", reason: "log cleanup on web1",
          policy_quote: "Approve log cleanup on web hosts.", policy_version: 3, trace: "pilot/#traces?ref=abcdef123456", decided_ms: 1,
          run_id: "r1", run_status: "failed", incident_after: 7, human_decision: "", human_by: "", flag: "", flag_note: "" }],
        total: 1,
        summary: { total: 4, approve: 2, reject: 1, defer: 1, disagreed: 1, flagged: 1, failed_outcomes: 1 },
      });
    });
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
    render(<QueryClientProvider client={qc}><ToastProvider><DecisionHistory canFlag /></ToastProvider></QueryClientProvider>);
    expect(await screen.findByTestId("aa-summary")).toHaveTextContent("4 decisions · 2 approved · 1 rejected · 1 deferred · disagreed 1 (25%) · 1 flagged · 1 failed outcomes");
    const table = screen.getByRole("region", { name: "AI approver decision history" });
    expect(table).toHaveTextContent('Policy v3: "Approve log cleanup on web hosts."');
    expect(table).toHaveTextContent("run failed");
    expect(table).toHaveTextContent("incident #7 after");
    fireEvent.click(screen.getByLabelText("Outcome failed"));
    await waitFor(() => expect(calls.at(-1)?.url).toContain("failed=1"));
    fireEvent.click(await screen.findByRole("button", { name: "Flag this decision" }));
    fireEvent.change(await screen.findByLabelText("Note"), { target: { value: "web1 is not a web host" } });
    fireEvent.click(screen.getByRole("button", { name: "Save flag" }));
    await waitFor(() => expect(calls.find((c) => c.url.includes("/flag"))?.body).toEqual({ verdict: "wrong", note: "web1 is not a web host" }));
  });

  it("lists only ai-supervisor tokens, explains how to make one, and warns when the token lost the role", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      if (String(input).includes("/api/ai/prompts/overlays/")) return Response.json({ versions: [] });
      return Response.json({ ...data(), tokens: [{ name: "ops_ai", role: "ai-operator", decide_max: null, can_approve: false }], token_unusable: true });
    });
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
    render(<QueryClientProvider client={qc}><ToastProvider><AiApproverPage me={me} /></ToastProvider></QueryClientProvider>);
    const hint = await screen.findByTestId("aa-no-tokens");
    expect(hint).toHaveTextContent("Create an MCP token with the ai-supervisor role (view + run.approve)");
    expect(screen.getByRole("link", { name: "Settings → MCP" })).toHaveAttribute("href", "#mcp");
    expect(screen.queryByRole("option", { name: /ops_ai/ })).toBeNull();
    expect(screen.getByTestId("aa-token-unusable")).toHaveTextContent("no longer has the ai-supervisor role");
    expect(hasSupervisorRole("ai-operator, ai-supervisor")).toBe(true);
    expect(hasSupervisorRole("ai-operator")).toBe(false);
  });

  it("preselects ?token=<name> in the picker without saving it", async () => {
    window.location.hash = "#ai-approver?token=sup2";
    const puts: unknown[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      if (init?.method === "PUT") puts.push(init.body);
      if (String(input).includes("/api/ai/prompts/overlays/")) return Response.json({ versions: [] });
      return Response.json({ ...data(), tokens: [...data().tokens, { name: "sup2", role: "ai-operator,ai-supervisor", decide_max: "major", can_approve: true }] });
    });
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
    render(<QueryClientProvider client={qc}><ToastProvider><AiApproverPage me={me} /></ToastProvider></QueryClientProvider>);
    await waitFor(() => expect(screen.getByLabelText("Run as (MCP token)")).toHaveValue("sup2"));
    expect(puts).toHaveLength(0);
    window.location.hash = "";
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
