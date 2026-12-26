// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ToastProvider } from "../../components/ui/Toast";
import { parseHash } from "../../router/hashRouter";
import { aiApproverHref } from "../../components/ai/AiApproverLink";
import { AiApproverDecisionsPage } from "./AiApproverDecisionsPage";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  window.location.hash = "";
});

const ROW = {
  approval_id: "abcdef123456", token: "boss_ai", requester: "mcp:ops_ai", item: "book:fix_disk v1", severity: "warning", hosts: "web-1",
  decision: "approve", reason: "log cleanup on web-1", policy_quote: "Approve log cleanup on web hosts.", policy_version: 3,
  item_n: 2, item_title: "Log cleanup", checks: ["request", "breakdown"],
  matched: [{ n: 1, title: "Weekends", applies: false, failed: ["weekday mon not in sat, sun"] }, { n: 2, title: "Log cleanup", applies: true, failed: [] }],
  trace: "pilot/#traces?ref=abcdef123456", decided_ms: 1, run_id: "r1", run_status: "failed", incident_after: 7, human_decision: "", human_by: "", flag: "", flag_note: "",
};

describe("AI Approver Decisions log", () => {
  it("lists decisions with the policy item, filters from the address and the form, pages, expands and flags", async () => {
    window.location.hash = "#ai-approver-decisions?token=boss_ai";
    const calls: { url: string; body?: unknown }[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      calls.push({ url, body: init?.body ? JSON.parse(String(init.body)) : undefined });
      if (url.includes("/flag")) return Response.json({ flagged: "wrong" });
      if (url.includes("/who")) return Response.json({ tokens: [{ name: "boss_ai", enabled: true }] });
      if (url.includes("/breakdown")) return Response.json({});
      return Response.json({ rows: [ROW], total: 120, summary: { total: 120, approve: 80, reject: 20, defer: 10, disagreed: 3, flagged: 2, failed_outcomes: 4 } });
    });
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
    render(<QueryClientProvider client={qc}><ToastProvider><AiApproverDecisionsPage /></ToastProvider></QueryClientProvider>);
    expect(await screen.findByTestId("aad-summary")).toHaveTextContent("120 decisions · 80 approved");
    expect(calls.find((c) => c.url.includes("/decisions?"))?.url).toContain("token=boss_ai");
    const table = screen.getByRole("region", { name: "AI approver decisions" });
    expect(screen.getByTestId("aad-item")).toHaveTextContent('[2] Log cleanup · v3"Approve log cleanup on web hosts."');
    expect(table).toHaveTextContent("run failed");
    expect(table).toHaveTextContent("incident #7 after");
    expect(table).toHaveTextContent("Book");
    fireEvent.change(screen.getByLabelText("Kind"), { target: { value: "flow" } });
    await waitFor(() => expect(calls.at(-1)?.url).toContain("kind=flow"));
    fireEvent.change(screen.getByLabelText("Reject category"), { target: { value: "review_failed" } });
    await waitFor(() => expect(calls.at(-1)?.url).toContain("reject_category=review_failed"));
    fireEvent.change(screen.getByLabelText("Decision"), { target: { value: "no_item" } });
    await waitFor(() => expect(calls.at(-1)?.url).toContain("decision=no_item"));
    fireEvent.change(screen.getByLabelText("Host"), { target: { value: "web-1" } });
    fireEvent.click(screen.getByLabelText("Flagged"));
    await waitFor(() => expect(calls.at(-1)?.url).toMatch(/host=web-1.*flagged=1|flagged=1.*host=web-1/));
    // Paging like the Audit Log.
    fireEvent.click(screen.getByRole("button", { name: /next/i }));
    await waitFor(() => expect(calls.at(-1)?.url).toContain("offset=50"));
    // Expand: facts summary and which items applied.
    fireEvent.click(screen.getByRole("button", { name: "Details of abcdef12" }));
    const det = await screen.findByTestId("aad-details-abcdef123456");
    expect(det).toHaveTextContent("weekday mon not in sat, sun");
    expect(det).toHaveTextContent("What this run does");
    fireEvent.click(screen.getByRole("button", { name: "Flag" }));
    fireEvent.change(await screen.findByLabelText("Note"), { target: { value: "wrong host" } });
    fireEvent.click(screen.getByRole("button", { name: "Save flag" }));
    await waitFor(() => expect(calls.find((c) => c.url.includes("/flag"))?.body).toEqual({ verdict: "wrong", note: "wrong host" }));
  });

  it("old history links lead to the log screen", () => {
    expect(aiApproverHref("history", "boss_ai")).toBe("#ai-approver-decisions?token=boss_ai");
    expect(parseHash("#ai-approver-decisions?token=x").view).toBe("ai-approver-decisions");
  });
});
