// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { MeResponse } from "../../api/types";
import { ToastProvider } from "../../components/ui/Toast";
import { parseHash } from "../../router/hashRouter";
import { ReviewStateCell } from "../automation/ReviewState";
import { DecisionsInboxPage, normalizeDecisionItems, resolveDecisionDeepLink } from "./DecisionsInboxPage";
import { FlowReviewPane, type FlowReviewStep } from "./FlowReviewPane";

const ME: MeResponse = {
  username: "kim", role: "supervisor", roles: ["supervisor"], permissions: ["view", "flow.review", "run.approve"],
  decide_max: "major", csrf: "c", welcome_seen: true, vgent_port: 7800,
};

const STEP: FlowReviewStep = {
  id: "fr-1", name: "fix_web", version: 3, sha256: "s", author: "mcp:ai_op", severity: "major", status: "pending",
  assignees: ["kim"], assign_reason: "upper approver", created_ms: Date.now() - 3_600_000, assigned_ms: Date.now() - 3_600_000,
  decided_by: "", decided_ms: 0, note: "", max_function_severity: "major", ai_approver: null, can_decide: true,
};

const DETAIL = {
  ...STEP,
  context: {
    diff: { base_version: 2, added: ['+ book_run("web-1", "restart_svc", {})'], removed: [] },
    breakdown: {
      kind: "flow", name: "fix_web", tree: { kind: "flow", name: "fix_web", version: 3, steps: [], children: [] },
      functions: [{ name: "service_restart", severity: "major", count: 1 }], params: [], hosts: ["web-1"], errors: [],
      summary: { functions: 1, max_function_severity: "major", writes: true, hosts: 1, books: 1, errors: 0, text: "" },
    },
    references: { books: [{ name: "restart_svc", exists: true, version: 1, valid: true, imports_deployed: false }], functions: [] },
  },
};

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

function mount(posts: { url: string; body: unknown }[]) {
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input);
    if (init?.method === "POST") {
      posts.push({ url, body: JSON.parse(String(init.body)) });
      return Response.json({ ok: true });
    }
    if (url === "/api/flow-reviews") return Response.json({ reviews: [STEP] });
    if (url === "/api/flow-reviews/fr-1") return Response.json(DETAIL);
    if (url === "/api/approvals") return Response.json({ approvals: [] });
    return Response.json({});
  });
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  render(<QueryClientProvider client={qc}><ToastProvider><DecisionsInboxPage me={ME} route={parseHash("#approvals/review/fr-1")} /></ToastProvider></QueryClientProvider>);
}

describe("flow reviews on the Approvals screen", () => {
  it("lists review steps with the flow, author, severity and who it waits for", () => {
    const [item] = normalizeDecisionItems({ flowReviews: [{ ...STEP, assignees: ["mcp:boss_ai"] }] });
    expect(item.kind).toBe("flow_review");
    expect(item.title).toBe("Review fix_web v3");
    expect(item.subtitle).toContain("waiting for mcp:boss_ai");
    expect(item.subtitle).toContain("a token reviews only when used over MCP");
    expect([item.severity, item.requester]).toEqual(["major", "mcp:ai_op"]);
    expect(resolveDecisionDeepLink(parseHash("#approvals/review/fr-1"))).toEqual({ kind: "flow_review", id: "fr-1" });
  });

  it("shows the diff, the breakdown and the references, and approves or rejects with a reason", async () => {
    const posts: { url: string; body: unknown }[] = [];
    mount(posts);
    await waitFor(() => expect(screen.getByTestId("filter-tab-flow_review")).toHaveTextContent("1"));
    await screen.findByTestId("flow-review-diff");
    const pane = screen.getByTestId("flow-review-pane");
    expect(within(pane).getByTestId("flow-review-diff")).toHaveTextContent('Since v2: 1 line(s) added');
    expect(within(pane).getByTestId("run-breakdown")).toHaveTextContent("service_restart · major");
    expect(within(pane).getByTestId("flow-review-refs")).toHaveTextContent("imports not deployed");
    fireEvent.change(within(pane).getByLabelText("Review note (optional)"), { target: { value: "checked" } });
    fireEvent.click(within(pane).getByRole("button", { name: "Approve (review)" }));
    await waitFor(() => expect(posts[0]).toEqual({ url: "/api/flow-reviews/fr-1/approve", body: { note: "checked" } }));
    fireEvent.click(within(pane).getByRole("button", { name: "Reject…" }));
    const dialog = within(await screen.findByRole("dialog"));
    expect(dialog.getByRole("button", { name: "Reject" })).toBeDisabled();
    fireEvent.change(dialog.getByLabelText("Reason (sent to the author)"), { target: { value: "targets prod" } });
    fireEvent.click(dialog.getByRole("button", { name: "Reject" }));
    await waitFor(() => expect(posts[1]).toEqual({ url: "/api/flow-reviews/fr-1/reject", body: { note: "targets prod" } }));
  });

  it("shows each review state on the Workflows list", () => {
    render(<ReviewStateCell r={{ state: "needs_review", assignees: ["kim", "mcp:boss_ai"], ai_approver: "boss_ai", since_ms: Date.now() - 7_200_000, step: "fr-1" }} />);
    expect(screen.getByTestId("review-state")).toHaveTextContent("needs review waiting for kim, mcp:boss_ai (a token reviews only when used over MCP)");
    expect(screen.getByRole("link")).toHaveAttribute("href", "#approvals/review/fr-1");
    cleanup();
    render(<ReviewStateCell r={{ state: "rejected", by: "kim", reason: "x".repeat(80), step: "fr-2" }} />);
    expect(screen.getByTestId("review-state")).toHaveAttribute("title", "x".repeat(80));
    expect(screen.getByTestId("review-state")).toHaveTextContent("rejected by kim · " + "x".repeat(60) + "…");
    cleanup();
    render(<ReviewStateCell r={{ state: "reviewed", by: "mcp:boss_ai", ai_approver: true, ms: Date.now() }} />);
    expect(screen.getByTestId("review-state")).toHaveTextContent("reviewed by mcp:boss_ai (token over MCP)");
    cleanup();
    render(<ReviewStateCell r={{ state: "passed_on", assignees: ["lee"], reason: "passed on: no review within 60 min", step: "fr-3" }} />);
    expect(screen.getByTestId("review-state")).toHaveTextContent("passed on waiting for lee");
  });

  it("says a step assigned to a token waits for someone to use it over MCP", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => Response.json({ ...DETAIL, assignees: ["mcp:boss_ai"], can_decide: false }));
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
    render(<QueryClientProvider client={qc}><ToastProvider><FlowReviewPane id="fr-1" onMutated={() => {}} /></ToastProvider></QueryClientProvider>);
    expect(await screen.findByTestId("flow-review-token-hint")).toHaveTextContent("it reviews only when someone uses it over MCP");
  });
});
