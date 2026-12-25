// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { MeResponse } from "../../../api/types";
import { SettingsHistoryPage } from "./SettingsHistoryPage";

const me: MeResponse = {
  username: "ada", role: "admin", roles: ["admin"], permissions: ["settings.manage"], decide_max: "critical", csrf: "c", welcome_seen: true, vgent_port: 7800,
};

function mount() {
  const urls: string[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    const url = String(input);
    urls.push(url);
    const older = url.includes("offset=50");
    return Response.json({
      entries: older
        ? [{ id: 6, at_ms: 1, actor: "kim", action: "setting.change", key: "approval.free_max", detail: "", old: null, new: "minor", secret: false }]
        : [
            { id: 9, at_ms: 3, actor: "mcp:ops_ai", action: "setting.change", key: "ai.enabled", detail: "", old: "true", new: "false", secret: false },
            { id: 8, at_ms: 2, actor: "ada", action: "setting.change", key: "chat.slack.bot_token", detail: "", old: "", new: "", secret: true },
          ],
      total: 51,
      offset: older ? 50 : 0,
      limit: 50,
      own_history: [{ label: "Incident rules", what: "Versions", href: "#settings/incidentrules" }],
    });
  });
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  render(<QueryClientProvider client={qc}><SettingsHistoryPage me={me} /></QueryClientProvider>);
  return urls;
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("Settings history", () => {
  it("lists changes old to new, secrets only as changed, links own histories, filters and pages", async () => {
    const urls = mount();
    const table = await screen.findByRole("region", { name: "Settings history" });
    const rows = within(table).getAllByRole("row");
    expect(rows[1]).toHaveTextContent("mcp:ops_ai");
    expect(rows[1]).toHaveTextContent("true → false");
    expect(rows[2]).toHaveTextContent("changed (secret");
    expect(rows[2]).toHaveTextContent("value not shown");
    expect(screen.getByRole("link", { name: "Incident rules" })).toHaveAttribute("href", "#settings/incidentrules");
    expect(within(rows[1]).getByRole("link", { name: "Audit Log" })).toHaveAttribute("href", "#audit?id=9");
    fireEvent.click(screen.getByRole("button", { name: /Older/ }));
    expect(await screen.findByText("(not set)")).toBeInTheDocument();
    expect(screen.getByText("Page 2")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Key starts with"), { target: { value: "notify." } });
    fireEvent.change(screen.getByLabelText("Who"), { target: { value: "kim" } });
    fireEvent.click(screen.getByRole("button", { name: "Filter" }));
    await waitFor(() => expect(urls.at(-1)).toBe("/api/settings/history?limit=50&prefix=notify.&actor=kim"));
  });
});
