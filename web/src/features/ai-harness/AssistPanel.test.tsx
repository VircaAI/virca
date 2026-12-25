// SPDX-License-Identifier: AGPL-3.0-only

import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AssistPanel } from "./AiHarnessPage";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("Ask AI in the overlay editor", () => {
  it("drafts, shows the proposal as a diff, and only fills the editor on Apply", async () => {
    const fetch = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      Response.json({ mode: "draft", proposed: "Report in Korean.\nAlways mention disk usage.", notes: ["Added disk usage."] }),
    );
    const apply = vi.fn();
    render(<AssistPanel scope="task:schedule_work" text="Report in Korean." onApply={apply} />);
    fireEvent.change(screen.getByLabelText("What you want"), { target: { value: "always mention disk usage" } });
    fireEvent.click(screen.getByRole("button", { name: "Revise" }));
    expect(await screen.findByText("Added disk usage.")).toBeInTheDocument();
    expect(String(fetch.mock.calls[0][0])).toBe("/api/ai/harness/assist");
    expect(JSON.parse(String((fetch.mock.calls[0][1] as RequestInit).body))).toEqual({
      scope: "task:schedule_work", mode: "draft", instruction: "always mention disk usage", draft: "Report in Korean.",
    });
    expect(screen.getByText("Proposed change")).toBeInTheDocument();
    expect(fetch.mock.calls.every((c) => (c[1] as RequestInit | undefined)?.method !== "PUT"), "never saves").toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Apply to editor" }));
    expect(apply).toHaveBeenCalledWith("Report in Korean.\nAlways mention disk usage.");
    expect(screen.queryByTestId("assist-result")).toBeNull();
  });

  it("reviews the draft, and Discard drops the proposal", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      Response.json({ mode: "review", proposed: "Be brief.", notes: ["'Never approve' belongs in the role, not the prompt."] }),
    );
    const apply = vi.fn();
    render(<AssistPanel scope="site_policy" text="Be brief. Never approve." onApply={apply} />);
    fireEvent.click(screen.getByRole("button", { name: "Review" }));
    expect(await screen.findByText(/belongs in the role/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Discard" }));
    await waitFor(() => expect(screen.queryByTestId("assist-result")).toBeNull());
    expect(apply).not.toHaveBeenCalled();
  });

  it("says why when the AI cannot answer", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      Response.json({ error: "the AI budget is used up: daily LLM budget exceeded" }, { status: 429 }),
    );
    render(<AssistPanel scope="site_policy" text="Be brief." onApply={vi.fn()} />);
    fireEvent.click(screen.getByRole("button", { name: "Review" }));
    expect(await screen.findByText(/budget is used up/)).toBeInTheDocument();
  });
});
