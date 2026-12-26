// SPDX-License-Identifier: AGPL-3.0-only

import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { AiApproverLabel } from "../../features/decisions/AiApproverLabel";
import { setSessionPermissions } from "../../lib/session";
import { parseHash } from "../../router/hashRouter";
import { AiApproverLink, aiApproverOn, isAiApprover } from "./AiApproverLink";

afterEach(() => {
  cleanup();
  setSessionPermissions([]);
});

describe("links to the AI approver settings", () => {
  it("are links for settings.manage and plain text for everyone else", () => {
    setSessionPermissions(["settings.manage"]);
    render(<AiApproverLink tab="history">history</AiApproverLink>);
    expect(screen.getByRole("link", { name: "history" })).toHaveAttribute("href", "#ai-approver?tab=history");
    cleanup();
    setSessionPermissions(["view"]);
    render(<AiApproverLink>settings</AiApproverLink>);
    expect(screen.queryByRole("link")).toBeNull();
    expect(screen.getByText("settings")).toBeInTheDocument();
  });

  it("the inbox label links an escalated decision to the Decision history", () => {
    setSessionPermissions(["settings.manage"]);
    render(<AiApproverLabel ai={{ state: "escalated", reason: "the AI deferred", token: "boss_ai" }} />);
    expect(screen.getByRole("link", { name: "AI approver decision history" })).toHaveAttribute("href", "#ai-approver?tab=history&token=boss_ai");
  });

  it("old #settings/aiapprover links open the AI approver view", () => {
    expect(parseHash("#settings/aiapprover?tab=history").view).toBe("ai-approver");
  });

  it("knows the AI approver token with or without mcp:", () => {
    const who = { tokens: [{ name: "boss_ai", enabled: true }, { name: "web_ai", enabled: false }] };
    expect(isAiApprover(who, "mcp:boss_ai")).toBe(true);
    expect(isAiApprover(who, "boss_ai")).toBe(true);
    expect(isAiApprover(who, "mcp:web_ai")).toBe(false);
    expect(aiApproverOn(who, "mcp:web_ai")).toBe(false);
    expect(aiApproverOn(who, "mcp:ops_ai")).toBeUndefined();
  });
});
