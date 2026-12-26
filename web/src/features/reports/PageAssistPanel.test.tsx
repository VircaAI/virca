// SPDX-License-Identifier: AGPL-3.0-only

import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { PageAssistPanel } from "./PageAssistPanel";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const answer = (ok: boolean) => ({
  mode: "draft",
  proposed: "{%@\n@title = Failed runs\n%}\n# Failed runs\n",
  notes: ["Uses book/runs grouped by host."],
  validation: { ok, errors: ok ? [] : [{ line: 4, col: 1, message: "unknown function" }], warnings: [] },
});

describe("Ask AI in the ActionPage editor", () => {
  it("drafts, shows the validity badge and the diff, and only fills the editor on Apply", async () => {
    const fetch = vi.spyOn(globalThis, "fetch").mockResolvedValue(Response.json(answer(true)));
    const apply = vi.fn();
    render(<PageAssistPanel source="" lastError="" onApply={apply} />);
    fireEvent.change(screen.getByLabelText("What you want"), { target: { value: "weekly failed runs per host" } });
    fireEvent.click(screen.getByRole("button", { name: "Draft" }));
    expect(await screen.findByText("valid ✓")).toBeInTheDocument();
    expect(screen.getByText("Proposed change")).toBeInTheDocument();
    expect(String(fetch.mock.calls[0][0])).toBe("/api/pages/assist");
    expect(JSON.parse(String((fetch.mock.calls[0][1] as RequestInit).body))).toEqual({
      mode: "draft", instruction: "weekly failed runs per host", source: "", error: "",
    });
    fireEvent.click(screen.getByRole("button", { name: "Apply to editor" }));
    expect(apply).toHaveBeenCalledWith(answer(true).proposed);
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("fixes with the last error, shows what is still invalid, and Discard drops it", async () => {
    const fetch = vi.spyOn(globalThis, "fetch").mockResolvedValue(Response.json({ ...answer(false), mode: "fix" }));
    const apply = vi.fn();
    render(<PageAssistPanel source="{%@\n@title = x\n%}" lastError="line 4:1: bad" onApply={apply} />);
    fireEvent.click(screen.getByRole("button", { name: "Fix" }));
    expect(await screen.findByText("not valid")).toBeInTheDocument();
    expect(screen.getByText("line 4: unknown function")).toBeInTheDocument();
    expect(JSON.parse(String((fetch.mock.calls[0][1] as RequestInit).body))).toMatchObject({ mode: "fix", error: "line 4:1: bad" });
    fireEvent.click(screen.getByRole("button", { name: "Discard" }));
    expect(screen.queryByTestId("page-assist-result")).toBeNull();
    expect(apply).not.toHaveBeenCalled();
  });

  it("disables Fix without an error and says why the AI could not answer", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(Response.json({ error: "ai disabled: an admin turned AI off" }, { status: 503 }));
    render(<PageAssistPanel source="x" lastError="" onApply={vi.fn()} />);
    expect(screen.getByRole("button", { name: "Fix" })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "Explain" }));
    expect(await screen.findByText(/ai disabled/)).toBeInTheDocument();
  });
});
