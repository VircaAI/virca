// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ToastProvider } from "../../../components/ui/Toast";
import { GeneralPage } from "./GeneralPage";

const me = {
  username: "kim", role: "admin", roles: ["admin"], permissions: ["settings.manage", "view"],
  decide_max: "critical", csrf: "", welcome_seen: true, vgent_port: 7800,
};
const settings = {
  approval_free_max: "minor", approval_free_ceiling: "warning",
  levels: ["normal", "minor", "warning", "major", "critical"],
  language: "en", languages: [{ code: "en", name: "English" }],
  host_auto_remove_hours: 0, run_keep_days: 90, audit_keep_days: 365,
  retention_last_sweep: { ms: 1_700_000_000_000, book_runs: 2, flow_runs: 1, page_runs: 0, approvals: 1, audit: 4, files: 3 },
  can_edit: true,
};

async function mount() {
  const puts: Record<string, unknown>[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (url, init) => {
    if (url === "/api/config-history") return Response.json({ history: [] });
    if (url !== "/api/settings") throw new Error(`unexpected URL ${String(url)}`);
    if (init?.method === "PUT") {
      puts.push(JSON.parse(String(init.body)));
      return Response.json({});
    }
    return Response.json(settings);
  });
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  render(
    <QueryClientProvider client={qc}>
      <ToastProvider><GeneralPage me={me} /></ToastProvider>
    </QueryClientProvider>,
  );
  await screen.findByText("Data retention");
  return { puts };
}

const saveRetention = () => {
  const card = screen.getByText("Data retention").closest(".virca-sections > *") as HTMLElement;
  fireEvent.click(Array.from(card.querySelectorAll("button")).find((b) => b.textContent === "Save")!);
};

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("GeneralPage data retention", () => {
  it("renders the current values, the hint and the last sweep", async () => {
    await mount();
    expect((screen.getByLabelText("Runs (days)") as HTMLInputElement).value).toBe("90");
    expect((screen.getByLabelText("Audit log (days)") as HTMLInputElement).value).toBe("365");
    expect(screen.getByText("0 = keep forever.")).toBeTruthy();
    expect(screen.getByText(/3 runs, 1 approvals, 4 audit rows, 3 files deleted/)).toBeTruthy();
  });

  it("saves both values", async () => {
    const { puts } = await mount();
    fireEvent.change(screen.getByLabelText("Runs (days)"), { target: { value: "30" } });
    fireEvent.change(screen.getByLabelText("Audit log (days)"), { target: { value: "0" } });
    saveRetention();
    await vi.waitFor(() => expect(puts).toEqual([{ run_keep_days: 30, audit_keep_days: 0, token_revoked_keep_days: -1 }]));
  });

  it("rejects out-of-range days without sending", async () => {
    const { puts } = await mount();
    fireEvent.change(screen.getByLabelText("Runs (days)"), { target: { value: "4000" } });
    saveRetention();
    expect(await screen.findByText(/whole numbers from 0 to 3650/)).toBeTruthy();
    expect(puts).toEqual([]);
  });
});
