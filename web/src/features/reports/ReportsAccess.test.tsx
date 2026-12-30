// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { MeResponse } from "../../api/types";
import { parseHash } from "../../router/hashRouter";
import { ToastProvider } from "../../components/ui/Toast";
import { ReportRunPage } from "./ReportRunPage";
import { ReportsPage } from "./ReportsPage";

function me(permissions: string[]): MeResponse {
  return { username: "kim", role: "viewer", roles: ["viewer"], permissions, level: "", csrf: "c", welcome_seen: true, vgent_port: 7800 };
}

function wrap(node: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return render(
    <QueryClientProvider client={qc}>
      <ToastProvider>{node}</ToastProvider>
    </QueryClientProvider>,
  );
}

const page = { name: "failures", version: 1, title: "Failures", params: [], valid: true, official: true };

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("report permissions", () => {
  it("needs page.view to open Reports and page.run to run", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) =>
      String(input).startsWith("/api/pages") ? Response.json([page]) : Response.json([]),
    );
    const { unmount } = wrap(<ReportsPage me={me(["view"])} route={parseHash("#pages")} />);
    expect(screen.getByText("Access denied")).toBeInTheDocument();
    unmount();

    const viewOnly = wrap(<ReportsPage me={me(["view", "page.view"])} route={parseHash("#pages")} />);
    fireEvent.click(await screen.findByRole("tab", { name: /Templates/ }));
    expect(await screen.findByText("Failures")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Run" })).toBeNull();
    viewOnly.unmount();

    wrap(<ReportsPage me={me(["view", "page.view", "page.run"])} route={parseHash("#pages")} />);
    fireEvent.click(await screen.findByRole("tab", { name: /Templates/ }));
    expect(await screen.findByRole("button", { name: "Run" })).toBeInTheDocument();
  });

  it("explains a result held back for incident.view instead of showing it", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async () =>
      Response.json({
        pg_exid: "p1", name: "failures", version: 1, title: "Failures", status: "completed", created_ms: 1,
        doc: "", log: [], doc_hidden: "incident.view", sources: [{ source: "incidents", rows: 3 }],
      }),
    );
    wrap(<ReportRunPage pgExid="p1" canRun={false} />);
    expect(await screen.findByTestId("report-doc-hidden")).toHaveTextContent("needs the incident.view permission");
    expect(screen.queryByText("Download .md")).toBeNull();
    expect(screen.queryByRole("button", { name: "Run again" })).toBeNull();
  });
});
