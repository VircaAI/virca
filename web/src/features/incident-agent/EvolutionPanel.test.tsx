// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { EvolutionPanel, lineDiff } from "./EvolutionPanel";

const evolution = {
  bundles: [
    { id: "incident", label: "Incident agent", evolves: true, scopes: [] },
    { id: "approver", label: "AI approver", evolves: false, scopes: [] },
  ],
  proposals: [
    {
      scope: "incident_guide:global",
      version: 3,
      content: "Lead with the cause.\nName the failing host first.",
      base_content: "Lead with the cause.",
      base_version: 2,
      by: "incident agent",
      ms: 1,
      note: "two cases missed the host",
      status: "shadow",
      cases: [41, 42],
      decided_by: "",
      decided_ms: 0,
      evals: [{ tier: "live", total: 4, failed: 0, passed: true, by: "admin", created_ms: 2 }],
      candidates: { runs: 6, judged: 5, better: 2, worse: 0, harmful: 0 },
    },
  ],
  timeline: [
    { scope: "incident_guide:global", version: 2, content: "", base_version: 1, by: "incident agent", ms: 1, note: "", status: "active", cases: [], decided_by: "kim", decided_ms: 3, evals: [] },
  ],
  can_approve: true,
  can_manage: true,
  max_diff_bytes: 1500,
  reflection: { runs: 0, last_ms: 0, last_note: "", last_status: "", cases_since: 4, every_cases: 10, min_gap_hours: 24 },
};

function renderPanel() {
  const fetch = vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url === "/api/ai/harness/evolution") return Response.json(evolution);
    return Response.json({ status: "active" });
  });
  vi.stubGlobal("fetch", fetch);
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <EvolutionPanel />
    </QueryClientProvider>,
  );
  return fetch;
}

describe("EvolutionPanel", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("diffs lines", () => {
    expect(lineDiff("a\nb", "a\nc")).toEqual([
      { sign: "-", text: "b" },
      { sign: " ", text: "a" },
      { sign: "+", text: "c" },
    ]);
  });

  it("shows the review queue with the diff, cited cases and eval, and promotes and rolls back", async () => {
    const fetch = renderPanel();
    expect(await screen.findByText("Review queue (1)")).toBeInTheDocument();
    expect(screen.getByText(/Never evolves: AI approver/)).toBeInTheDocument();
    expect(screen.getByLabelText("reflection")).toHaveTextContent("not run yet · 4 new case(s); the next one starts after 10, at most once per 24 h");
    expect(screen.getByLabelText("diff incident_guide:global v3")).toHaveTextContent("+ Name the failing host first.");
    expect(screen.getByRole("link", { name: "#41" })).toHaveAttribute("href", "#incidents/41");
    expect(screen.getByText(/live 4\/4 passed/)).toBeInTheDocument();
    expect(screen.getByText(/Candidate runs: 6 \(5 judged: 2 better, 0 worse, 0 harmful\)/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Try in shadow" })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Run live eval" }));
    await waitFor(() => expect(fetch.mock.calls.some((c) => String(c[0]) === "/api/ai/harness/proposals/incident_guide%3Aglobal/3/eval")).toBe(true));
    fireEvent.click(screen.getByRole("button", { name: "Promote" }));
    await waitFor(() => expect(fetch.mock.calls.some((c) => String(c[0]) === "/api/ai/harness/proposals/incident_guide%3Aglobal/3/promote")).toBe(true));
    fireEvent.click(screen.getByRole("button", { name: "Roll back" }));
    await waitFor(() => expect(fetch.mock.calls.some((c) => String(c[0]) === "/api/ai/harness/proposals/incident_guide%3Aglobal/2/rollback")).toBe(true));
  });
});
