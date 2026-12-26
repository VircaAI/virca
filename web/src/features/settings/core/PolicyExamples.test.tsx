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
    expect(screen.getByRole("region", { name: "Weekend on-call" })).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Search templates"), { target: { value: "Weekend: nothing on prod" } });
    expect(screen.getByText("When: Weekends · hosts prod-*")).toBeInTheDocument();
    expect(screen.getByText("Use when: Keep production changes to weekdays.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Copy" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(expect.stringContaining("1. Weekend: nothing on prod\n   When: Weekends · hosts prod-*")));
    fireEvent.click(screen.getByRole("button", { name: "Add as item" }));
    expect(onAdd).toHaveBeenLastCalledWith(expect.objectContaining({ title: "Weekend: nothing on prod", enabled: true, applies_when: { weekdays: ["sat", "sun"], host_names: ["prod-*"] } }));
  });
});
