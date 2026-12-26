// SPDX-License-Identifier: AGPL-3.0-only

import { renderHook, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { useHashRoute } from "./hashRouter";

describe("route redirects", () => {
  it("#settings/aiapprover goes to #ai-approver with its query", async () => {
    window.history.replaceState(null, "", "#settings/aiapprover?token=sup");
    const { result } = renderHook(() => useHashRoute());
    await waitFor(() => expect(window.location.hash).toBe("#ai-approver?token=sup"));
    expect(result.current.view).toBe("ai-approver");
    window.history.replaceState(null, "", "#");
  });

  it("old Decision history links (?tab=history) go to the AI Approver Decisions log with their filters", async () => {
    for (const old of ["#ai-approver?tab=history&token=sup", "#settings/aiapprover?tab=history&token=sup"]) {
      window.history.replaceState(null, "", old);
      const { result, unmount } = renderHook(() => useHashRoute());
      await waitFor(() => expect(window.location.hash).toBe("#ai-approver-decisions?token=sup"));
      expect(result.current.view).toBe("ai-approver-decisions");
      unmount();
    }
    window.history.replaceState(null, "", "#");
  });

  it("Roles and permissions and Approver chain moved from Settings to the sidebar", async () => {
    for (const [old, to] of [["#settings/roles", "#roles"], ["#settings/chain", "#chain"]]) {
      window.history.replaceState(null, "", old);
      const { unmount } = renderHook(() => useHashRoute());
      await waitFor(() => expect(window.location.hash).toBe(to));
      unmount();
    }
    window.history.replaceState(null, "", "#");
  });

  it("the old combined #decisions inbox opens Approvals or Requests", async () => {
    for (const [old, to] of [["#decisions", "#approvals"], ["#decisions/deploy/d1", "#requests/deploy/d1"], ["#decisions/approval/a1", "#approvals/a1"]]) {
      window.history.replaceState(null, "", old);
      const { unmount } = renderHook(() => useHashRoute());
      await waitFor(() => expect(window.location.hash).toBe(to));
      unmount();
    }
    window.history.replaceState(null, "", "#");
  });
});
