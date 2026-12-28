// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ToastProvider } from "../../components/ui/Toast";
import { DeployActions } from "./DeployActions";
import type { DeployRequestSummary } from "./DeployDetailPane";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const REQ: DeployRequestSummary = {
  id: "dep-1", name: "disk", os: "darwin", version: 1, base_version: 0, action_group: "mac-lab", function_request: "", purpose: "disk check",
  severity: "normal", requester: "op", status: "pending", assignees: ["boss"], assign_reason: "", decided_by: "", decided_ms: 0, note: "",
  created_ms: 1, bundle: "", can_decide: true, mine: false,
};

function mount(bodies: unknown[]) {
  vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
    bodies.push(JSON.parse(String(init?.body ?? "{}")));
    return Response.json({ status: "rejected" });
  });
  render(
    <QueryClientProvider client={new QueryClient()}>
      <ToastProvider>
        <DeployActions items={[REQ]} />
      </ToastProvider>
    </QueryClientProvider>,
  );
}

describe("rejecting a deploy request", () => {
  it("refuses only the request's action group by default", async () => {
    const bodies: unknown[] = [];
    mount(bodies);
    fireEvent.click(screen.getByRole("button", { name: "Reject…" }));
    expect(screen.getByText(/refuses the deploy to mac-lab only/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText(/Reason/), { target: { value: "not on lab Macs" } });
    fireEvent.click(screen.getByRole("button", { name: "Reject" }));
    await waitFor(() => expect(bodies).toEqual([{ approve: false, note: "not on lab Macs" }]));
  });

  it("also rejects the file version when the content itself is wrong", async () => {
    const bodies: unknown[] = [];
    mount(bodies);
    fireEvent.click(screen.getByRole("button", { name: "Reject…" }));
    fireEvent.change(screen.getByLabelText(/Reason/), { target: { value: "the parser is wrong" } });
    fireEvent.click(screen.getByRole("checkbox", { name: /content itself is wrong/ }));
    fireEvent.click(screen.getByRole("button", { name: "Reject" }));
    await waitFor(() => expect(bodies).toEqual([{ approve: false, note: "the parser is wrong", reject_file: true }]));
  });
});
