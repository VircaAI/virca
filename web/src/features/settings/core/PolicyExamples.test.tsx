// SPDX-License-Identifier: AGPL-3.0-only

import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ToastProvider } from "../../../components/ui/Toast";
import { POLICY_EXAMPLES, PolicyExamples } from "./PolicyExamples";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("policy item templates", () => {
  it("ships grouped templates with conditions, a search, Copy and Add as item", async () => {
    expect(POLICY_EXAMPLES.length).toBeGreaterThanOrEqual(25);
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.assign(navigator, { clipboard: { writeText } });
    const onAdd = vi.fn();
    render(<ToastProvider><PolicyExamples canEdit onAdd={onAdd} /></ToastProvider>);
    expect(screen.getByRole("region", { name: "Weekday and weekend" })).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Search templates"), { target: { value: "No weekend changes" } });
    expect(screen.getByText("When: Weekends")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Copy" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(expect.stringContaining("1. No weekend changes\n   When: Weekends")));
    fireEvent.click(screen.getByRole("button", { name: "Add as item" }));
    expect(onAdd).toHaveBeenLastCalledWith(expect.objectContaining({ title: "No weekend changes", enabled: true, applies_when: { weekdays: ["sat", "sun"] } }));
  });
});
