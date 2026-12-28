// SPDX-License-Identifier: AGPL-3.0-only

import { renderHook, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { parseHash, useHashRoute } from "./hashRouter";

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

  it("old Roles, Approval lines and Approver chain links open their new places", async () => {
    // Rendered as their page at once, so the app shell's unknown-route guard leaves them alone.
    expect(parseHash("#settings/lines").view).toBe("roles");
    expect(parseHash("#lines").view).toBe("roles");
    expect(parseHash("#settings/chain").view).toBe("chain");
    expect(parseHash("#approvals-setup?tab=chain").view).toBe("chain");
    expect(parseHash("#approvals-setup").view).toBe("roles");
    // Approval lines are gone: their old links open role levels; Approver chain stays its own page.
    for (const [old, to] of [
      ["#settings/roles", "#roles"],
      ["#settings/chain", "#chain"],
      ["#settings/lines", "#roles"],
      ["#lines", "#roles"],
      ["#approvals-setup?tab=chain", "#chain"],
      ["#approvals-setup", "#roles"],
    ]) {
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
