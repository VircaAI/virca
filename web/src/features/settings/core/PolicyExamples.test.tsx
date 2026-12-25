// SPDX-License-Identifier: AGPL-3.0-only

import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ToastProvider } from "../../../components/ui/Toast";
import { POLICY_EXAMPLES, PolicyExamples } from "./PolicyExamples";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("policy examples", () => {
  it("ships grouped examples with a search, Copy and Insert", async () => {
    expect(POLICY_EXAMPLES.length).toBeGreaterThanOrEqual(25);
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.assign(navigator, { clipboard: { writeText } });
    const onInsert = vi.fn();
    render(<ToastProvider><PolicyExamples canEdit onInsert={onInsert} /></ToastProvider>);
    expect(screen.getByRole("region", { name: "Weekday and weekend" })).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Search examples"), { target: { value: "No weekend changes" } });
    const ex = POLICY_EXAMPLES.find((e) => e.title === "No weekend changes")!;
    expect(screen.getAllByText(ex.text)).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "Copy" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(ex.text));
    fireEvent.click(screen.getByRole("button", { name: "Insert at cursor" }));
    expect(onInsert).toHaveBeenLastCalledWith(ex.text, "cursor");
    fireEvent.click(screen.getByRole("button", { name: "Append" }));
    expect(onInsert).toHaveBeenLastCalledWith(ex.text, "append");
  });
});
