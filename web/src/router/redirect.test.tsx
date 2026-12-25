// SPDX-License-Identifier: AGPL-3.0-only

import { renderHook, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { useHashRoute } from "./hashRouter";

describe("route redirects", () => {
  it("#settings/aiapprover goes to #ai-approver with its query", async () => {
    window.history.replaceState(null, "", "#settings/aiapprover?tab=history");
    const { result } = renderHook(() => useHashRoute());
    await waitFor(() => expect(window.location.hash).toBe("#ai-approver?tab=history"));
    expect(result.current.view).toBe("ai-approver");
    window.history.replaceState(null, "", "#");
  });
});
