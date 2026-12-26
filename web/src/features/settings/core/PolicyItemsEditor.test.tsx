// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ToastProvider } from "../../../components/ui/Toast";
import { RunBreakdownView, type Breakdown } from "../../decisions/RunBreakdown";
import { PolicyItemsEditor } from "./PolicyItemsEditor";
import { asText, diffItems, summary, type PolicyItem } from "./policyItems";

const SUGGEST = { hosts: ["web-1"], tags: ["dev", "prod"], groups: ["web"], requesters: ["mcp:ai_op"], roles: ["ai-operator"], functions: ["service_restart"] };

const saved: PolicyItem[] = [
  { id: "a", title: "Weekend cleanups", enabled: true, applies_when: { weekdays: ["sat", "sun"], max_severity: "warning" }, body: "Approve log cleanup." },
  { id: "b", title: "Dev hosts", enabled: true, applies_when: { host_tags: ["dev"] }, body: "Approve on dev." },
];

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

function mount(calls: { url: string; method: string; body?: unknown }[], start: PolicyItem[] = saved) {
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ url, method, body });
    if (url.endsWith("/policy") && method === "PUT") return Response.json({ token: "sup", scope: "task:approve_work:sup", version: 2, by: "ada", ms: 2, items: body.items });
    if (url.endsWith("/policy")) return Response.json({ token: "sup", scope: "task:approve_work:sup", version: 1, by: "ada", ms: 1, items: start });
    if (url.endsWith("/draft")) {
      return Response.json({ kind: "proposal", summary: "A staging night item and a catch-all.", problem: null,
        items: [{ id: "d1", title: "Staging nights", enabled: true, applies_when: { host_tags: ["env=staging"], times: ["18:00-09:00"] }, body: "Approve restarts." },
          { id: "d2", title: "Defer everything else", enabled: true, applies_when: {}, body: "Defer." }] });
    }
    if (url.endsWith("/test")) {
      return Response.json({
        outcome: "the AI would decide with the items that apply",
        items: [{ n: 1, id: "b", title: "Dev hosts", applies: true, failed: [] }, { n: 2, id: "a", title: "Weekend cleanups", applies: false, failed: ["weekday mon not in sat, sun"] }],
        ...(body.ai ? { ai: { decision: "approve", reason: "a dev host", policy_quote: "Approve on dev.", item: 1, valid_item: true } } : {}),
      });
    }
    if (url.endsWith("/api/approvals")) return Response.json({ approvals: [{ id: "req12345678", kind: "book", name: "fix_disk", version: 1, severity: "warning", requester: "mcp:ai_op", status: "pending", created_ms: 1 }] });
    if (url.includes("/history")) {
      return Response.json({ versions: [
        { version: 2, content: JSON.stringify({ items: [saved[1], saved[0]] }), by: "ada", ms: 2, note: "" },
        { version: 1, content: JSON.stringify({ items: saved }), by: "ada", ms: 1, note: "" },
      ] });
    }
    return Response.json({});
  });
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  render(
    <QueryClientProvider client={qc}><ToastProvider>
      <PolicyItemsEditor token="sup" canEdit others={["other"]} suggest={SUGGEST} onSaved={() => {}} />
    </ToastProvider></QueryClientProvider>,
  );
}

describe("policy items editor", () => {
  it("summarises conditions in plain English, reads as text and diffs per item", () => {
    expect(summary({ weekdays: ["sat", "sun"], host_tags: ["dev"], max_severity: "warning" })).toBe("Weekends · tags dev · up to warning");
    expect(summary({})).toBe("Always");
    expect(summary({ max_target_hosts: 10, allow_parallel_all: false })).toBe("at most 10 hosts · flows: not parallel to all");
    expect(summary({ weekdays: ["mon", "tue", "wed", "thu", "fri"], times: ["18:00-09:00"] })).toBe("Weekdays · 18:00-09:00");
    expect(asText(saved)).toContain("1. Weekend cleanups\n   When: Weekends · up to warning\n   Approve log cleanup.");
    const after = [{ ...saved[1], body: "Approve on dev and test." }, saved[0], { id: "c", title: "New", enabled: true, applies_when: {}, body: "x" }];
    const kinds = diffItems(saved, after).map((c) => `${c.kind}:${c.title}`);
    expect(kinds).toEqual(expect.arrayContaining(["added:New", "changed:Dev hosts", "moved:Dev hosts", "moved:Weekend cleanups"]));
    expect(diffItems(after, saved).some((c) => c.kind === "removed" && c.title === "New")).toBe(true);
  });

  it("adds, reorders with buttons, edits conditions, saves and discards the whole list", async () => {
    const calls: { url: string; method: string; body?: unknown }[] = [];
    mount(calls);
    expect(await screen.findByTestId("item-1-summary")).toHaveTextContent("Weekends · up to warning");
    // Reorder with the buttons.
    fireEvent.click(screen.getByRole("button", { name: "Move item 1 down" }));
    expect(within(screen.getByTestId("item-1")).getByText("Dev hosts")).toBeInTheDocument();
    expect(screen.getByText("Unsaved changes")).toBeInTheDocument();
    // Discard restores the saved list.
    fireEvent.click(screen.getByRole("button", { name: "Discard" }));
    expect(within(screen.getByTestId("item-1")).getByText("Weekend cleanups")).toBeInTheDocument();
    expect(screen.queryByText("Unsaved changes")).toBeNull();
    // Add an item, give it conditions with the chips and presets.
    fireEvent.click(screen.getByRole("button", { name: "Add item" }));
    const card = screen.getByTestId("item-3");
    fireEvent.change(within(card).getByLabelText("Title"), { target: { value: "Nights on prod" } });
    fireEvent.click(within(card).getByRole("button", { name: "Weekend" }));
    fireEvent.click(within(card).getByRole("button", { name: "After hours" }));
    const tags = within(card).getByLabelText("Host tags (every host has one of)");
    fireEvent.change(tags, { target: { value: "prod" } });
    fireEvent.keyDown(tags, { key: "Enter" });
    fireEvent.change(within(card).getByLabelText("Max function severity"), { target: { value: "minor" } });
    fireEvent.change(within(card).getByLabelText(/Max target hosts/), { target: { value: "10" } });
    fireEvent.change(within(card).getByLabelText("Parallel to many hosts (flows only)"), { target: { value: "no" } });
    expect(screen.getByTestId("item-3-summary")).toHaveTextContent("Weekends · 18:00-09:00 · tags prod · functions up to minor · at most 10 hosts · flows: not parallel to all");
    // × clears one condition.
    fireEvent.click(within(card).getByRole("button", { name: "Remove prod" }));
    expect(screen.getByTestId("item-3-summary")).toHaveTextContent("Weekends · 18:00-09:00 · functions up to minor · at most 10 hosts · flows: not parallel to all");
    fireEvent.change(within(card).getByLabelText("Body"), { target: { value: "Defer changes at night." } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(calls.some((c) => c.method === "PUT")).toBe(true));
    const put = calls.find((c) => c.method === "PUT")!;
    expect(put.url).toBe("/api/ai-approver/tokens/sup/policy");
    const items = (put.body as { items: PolicyItem[] }).items;
    expect(items).toHaveLength(3);
    expect(items[2]).toMatchObject({ title: "Nights on prod", body: "Defer changes at night.", applies_when: { weekdays: ["sat", "sun"], times: ["18:00-09:00"], max_function_severity: "minor", max_target_hosts: 10, allow_parallel_all: false } });
    expect(items[2].applies_when).not.toHaveProperty("host_tags");
  });

  it("reads the whole policy as text, shows history with a per-item diff, and tests items with and without AI", async () => {
    const calls: { url: string; method: string; body?: unknown }[] = [];
    mount(calls);
    await screen.findByTestId("item-1");
    fireEvent.click(screen.getByRole("button", { name: "Read as text" }));
    expect(screen.getByTestId("policy-text")).toHaveTextContent("2. Dev hosts When: tags dev Approve on dev.");
    fireEvent.click(screen.getByRole("button", { name: "Edit as cards" }));
    expect(await screen.findByTestId("policy-diff")).toHaveTextContent("moved");
    // The test panel: which items apply and why the others do not, then a dry run with AI.
    await screen.findByRole("option", { name: /fix_disk v1/ });
    fireEvent.click(screen.getByRole("button", { name: "Test" }));
    expect(await screen.findByTestId("policy-test-result")).toHaveTextContent("[2] Weekend cleanups");
    expect(screen.getByTestId("policy-test-result")).toHaveTextContent("weekday mon not in sat, sun");
    const test = calls.find((c) => c.url.endsWith("/test"))!;
    expect(test.body).toMatchObject({ approval_id: "req12345678", ai: false });
    expect((test.body as { items: PolicyItem[] }).items).toHaveLength(2);
    fireEvent.click(screen.getByRole("button", { name: "Try with AI" }));
    expect(await screen.findByTestId("policy-test-ai")).toHaveTextContent("approve [1] Approve on dev.");
  });

  it("shows what a run does: the tree, function chips, params, hosts and the summary", () => {
    const b: Breakdown = {
      kind: "flow", name: "fix_web",
      tree: { kind: "flow", name: "fix_web", version: 2, steps: [{ name: "go", calls: [{ name: "book_run", line: 2, kind: "book", book: "restart_svc", args: [], in_loop: false, in_branch: true }], rollback: [], steps: [] }],
        children: [{ kind: "book", name: "restart_svc", version: 1, conditional: true, steps: [{ name: "restart", calls: [{ name: "service_restart", line: 3, kind: "function", severity: "major", args: [], in_loop: false, in_branch: false }], rollback: [], steps: [] }] }] },
      functions: [{ name: "service_restart", severity: "major", count: 2, description: "Restart a service" }],
      params: [{ name: "svc", value: "nginx", used_in: [{ in: "book restart_svc", step: "restart", line: 3 }] }],
      hosts: ["web-1"],
      errors: [],
      summary: { functions: 1, max_function_severity: "major", writes: true, hosts: 1, books: 1, errors: 0, text: "" },
    };
    render(<RunBreakdownView b={b} />);
    expect(screen.getByTestId("bd-summary")).toHaveTextContent("1 function(s), highest major, changes something, 1 host(s), 1 book(s)");
    expect(screen.getByTestId("bd-functions")).toHaveTextContent("service_restart · major ×2");
    expect(screen.getByTestId("bd-node-book-restart_svc")).toHaveTextContent("only inside a condition");
    expect(screen.getByText(/svc = "nginx"/)).toBeInTheDocument();
    expect(screen.getByText("web-1")).toBeInTheDocument();
    cleanup();
    // A flow's fan-out: one line, flags, and each call's target (as of now).
    render(<RunBreakdownView b={{ ...b, fan_out: { as_of_ms: 1, max_hosts: null, parallel: true, batch: null, est_runs: null, est_calls: null,
      flags: ["unbounded_hosts", "parallel_all"], text: "host count unknown · parallel · calls unknown",
      calls: [{ line: 4, call: "book_start", book: "restart_svc", target: "each of param: hosts (no value)", hosts: null,
        loops: [{ loop: "loop over param: hosts (no value)", count: null }], parallel: true, runs: null, function_calls: null }] } }} />);
    expect(screen.getByTestId("bd-fanout-line")).toHaveTextContent("host count unknown · parallel · calls unknown");
    expect(screen.getByTestId("bd-fanout")).toHaveTextContent("(as of now)");
    expect(screen.getByTestId("bd-fanout")).toHaveTextContent("unbounded hosts");
    expect(screen.getByTestId("bd-fanout")).toHaveTextContent("parallel to many hosts");
    expect(screen.getByTestId("bd-fanout")).toHaveTextContent("line 4: book_start → restart_svc · each of param: hosts (no value) · hosts unknown");
    cleanup();
    // On an approval request the breakdown also carries what deciding it reviews.
    render(<RunBreakdownView b={{ ...b, context: { author: "mcp:ai_op", diff: { base_version: 1, added: ["+ service_restart(\"x\")"], removed: [] },
      references: { books: [{ name: "restart_svc", exists: true, version: 1, valid: true, imports_deployed: false }], functions: [], imports_deployed: true } } }} />);
    expect(screen.getByTestId("bd-context")).toHaveTextContent("Author mcp:ai_op");
    expect(screen.getByTestId("bd-context")).toHaveTextContent("since v1 (last approved or successful): 1 line(s) added");
    expect(screen.getByTestId("bd-context")).toHaveTextContent("restart_svc: imports not deployed");
    expect(screen.getByTestId("bd-diff")).toHaveTextContent('+ service_restart("x")');
    cleanup();
    render(<RunBreakdownView b={{ ...b, errors: ["book:x v1: unexpected end"], summary: { ...b.summary, errors: 1 } }} />);
    expect(screen.getByTestId("bd-errors")).toHaveTextContent("unexpected end");
  });

  it("empty policy: Ask AI first, then three starter sets; both only fill the editor", async () => {
    const calls: { url: string; method: string; body?: unknown }[] = [];
    mount(calls, []);
    const ask = await screen.findByTestId("policy-ask-ai");
    expect(ask).toHaveTextContent("Describe what this approver should do");
    const start = screen.getByTestId("policy-start");
    expect(ask.compareDocumentPosition(start) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(start.querySelectorAll("[data-testid^=starter-]")).toHaveLength(3);
    fireEvent.click(within(screen.getByTestId("starter-weekend-on-call")).getByRole("button", { name: "Use this set" }));
    expect(await screen.findByTestId("item-1-summary")).toHaveTextContent("Weekends · hosts prod-*");
    expect(calls.some((c) => c.method === "PUT")).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: "Discard" }));
    fireEvent.change(await screen.findByLabelText("Your request"), { target: { value: "Restarts on staging at night; defer the rest." } });
    fireEvent.click(screen.getByRole("button", { name: "Ask AI" }));
    expect(await screen.findByTestId("policy-ask-diff")).toHaveTextContent("added Staging nights");
    fireEvent.click(screen.getByRole("button", { name: "Apply" }));
    expect(await screen.findByTestId("item-1-summary")).toHaveTextContent("18:00-09:00 · tags env=staging");
    expect(calls.find((c) => c.url.endsWith("/draft"))?.body).toEqual({ instruction: "Restarts on staging at night; defer the rest.", items: [] });
    expect(calls.some((c) => c.method === "PUT")).toBe(false);
  });

  it("Ask AI on the whole list: a per-item diff against the editor, Apply fills without saving, an invalid proposal cannot be applied, questions get text", async () => {
    const calls: { url: string; method: string; body?: unknown }[] = [];
    let answer: unknown = {
      kind: "proposal", summary: "Dev rules first; weekend item stricter.", problem: null,
      items: [{ ...saved[1] }, { ...saved[0], applies_when: { weekdays: ["sat", "sun"], max_severity: "minor" } }, { id: "n", title: "Defer the rest", enabled: true, applies_when: {}, body: "Defer." }],
    };
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      calls.push({ url, method, body: init?.body ? JSON.parse(String(init.body)) : undefined });
      if (url.endsWith("/draft")) return Response.json(answer);
      if (url.endsWith("/policy")) return Response.json({ token: "sup", scope: "task:approve_work:sup", version: 1, by: "ada", ms: 1, items: saved });
      if (url.endsWith("/api/approvals")) return Response.json({ approvals: [] });
      if (url.includes("/history")) return Response.json({ versions: [] });
      return Response.json({});
    });
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
    render(<QueryClientProvider client={qc}><ToastProvider><PolicyItemsEditor token="sup" canEdit others={[]} suggest={SUGGEST} onSaved={() => {}} /></ToastProvider></QueryClientProvider>);
    await screen.findByTestId("item-1");
    const panel = screen.getByTestId("policy-ask-ai");
    fireEvent.change(within(panel).getByLabelText("Your request"), { target: { value: "put dev rules first, make the weekend item stricter" } });
    fireEvent.click(within(panel).getByRole("button", { name: "Ask AI" }));
    const diff = await screen.findByTestId("policy-ask-diff");
    expect(diff).toHaveTextContent("added Defer the rest");
    expect(diff).toHaveTextContent("changed Weekend cleanups conditions: Weekends · up to warning → Weekends · up to minor");
    expect(diff).toHaveTextContent("moved Dev hosts 2 → 1");
    expect((calls.find((c) => c.url.endsWith("/draft"))?.body as { items: PolicyItem[] }).items).toHaveLength(2);
    fireEvent.click(within(panel).getByRole("button", { name: "Apply" }));
    expect(within(screen.getByTestId("item-1")).getByText("Dev hosts")).toBeInTheDocument();
    expect(screen.getByTestId("item-3")).toHaveTextContent("Defer the rest");
    expect(screen.getByText("Unsaved changes")).toBeInTheDocument();
    expect(calls.some((c) => c.method === "PUT")).toBe(false);
    // Invalid proposal: the server's reason, and Apply is off.
    answer = { kind: "proposal", summary: "x", problem: "item 1: time range 25:00-1 must be HH:MM-HH:MM", items: [{ id: "z", title: "Bad", enabled: true, applies_when: { times: ["25:00-1"] }, body: "x" }] };
    fireEvent.click(within(panel).getByRole("button", { name: "Ask AI" }));
    expect(await screen.findByTestId("policy-ask-problem")).toHaveTextContent("time range 25:00-1");
    expect(within(panel).getByRole("button", { name: "Apply" })).toBeDisabled();
    // A question gets text only.
    answer = { kind: "explain", summary: "s", explanation: "Item 2 needs a dev tag; web-1 has none." };
    fireEvent.click(within(panel).getByRole("button", { name: "Ask AI" }));
    expect(await screen.findByTestId("policy-ask-explain")).toHaveTextContent("web-1 has none");
    expect(within(panel).queryByRole("button", { name: "Apply" })).toBeNull();
  });

  it("groups the flow-only fan-out fields, and adds or reports values typed but not added", async () => {
    const calls: { url: string; method: string; body?: unknown }[] = [];
    mount(calls);
    await screen.findByTestId("item-1");
    fireEvent.click(screen.getByRole("button", { name: "Add item" }));
    const card = screen.getByTestId("item-3");
    const fan = within(card).getByTestId("fanout-fields");
    expect(fan).toHaveTextContent("Flow fan-out (flows only)");
    expect(fan).toHaveTextContent("For a book: its target host count");
    expect(within(fan).getByLabelText("Unbounded hosts or loops (flows only)")).toBeInTheDocument();
    expect(within(card).getByLabelText("Item name patterns")).toHaveAttribute("placeholder", "e.g. fix_*");
    fireEvent.change(within(card).getByLabelText("Title"), { target: { value: "Nights" } });
    fireEvent.change(within(card).getByLabelText("Body"), { target: { value: "Defer." } });
    // A complete time range is added when the field is left, nothing is lost.
    fireEvent.change(within(card).getByLabelText("From time"), { target: { value: "22:00" } });
    fireEvent.change(within(card).getByLabelText("To time"), { target: { value: "06:00" } });
    fireEvent.blur(within(card).getByLabelText("To time"));
    expect(screen.getByTestId("item-3-summary")).toHaveTextContent("22:00-06:00");
    // Half a range blocks Save and names the item.
    fireEvent.change(within(card).getByLabelText("From date"), { target: { value: "2026-12-30" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText(/Item 3: a date range is typed but not added/)).toBeInTheDocument();
    expect(calls.some((c) => c.method === "PUT")).toBe(false);
    // Closing the card is blocked too, until it is added.
    fireEvent.click(within(card).getByRole("button", { name: "Add dates" }));
    expect(screen.getByTestId("item-3-summary")).toHaveTextContent("2026-12-30");
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(calls.some((c) => c.method === "PUT")).toBe(true));
    const items = (calls.find((c) => c.method === "PUT")!.body as { items: PolicyItem[] }).items;
    expect(items[2].applies_when).toMatchObject({ times: ["22:00-06:00"], dates: [{ from: "2026-12-30", to: "2026-12-30" }] });
  });
});
