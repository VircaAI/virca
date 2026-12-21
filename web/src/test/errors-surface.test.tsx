// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { ReactElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { FeedResponse, MeResponse } from "../api/types";
import { ToastProvider } from "../components/ui/Toast";
import { UI_CONTRACT } from "../contracts";
import { AuthGate } from "../features/auth/AuthGate";
import { HelpPage } from "../features/help/HelpPage";
import { NotificationBell } from "../features/notifications/NotificationBell";
import { OverviewPage } from "../features/overview/OverviewPage";
import { parseHash } from "../router/hashRouter";

/** A failed request must show as a failure, never as empty, zero, a default value or signed out. */

const ME: MeResponse = {
  username: "admin",
  role: "admin",
  roles: ["admin"],
  permissions: [...UI_CONTRACT.permissions],
  decide_max: "critical",
  csrf: "tok",
  welcome_seen: true, vgent_port: 7800,
};

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}
const boom = () => json({ error: "database is locked" }, 500);

function renderUi(ui: ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <ToastProvider>{ui}</ToastProvider>
    </QueryClientProvider>,
  );
}

const OVERVIEW = {
  hosts: { total: 3, accepted: 3, active: 2, pending: 0, lib_issues: 0, os_mismatch: 0 },
  groups: { total: 1, described: 1 },
  functions: { files: 1, deployed: 1, in_review: 0 },
  books: 1,
  flows: { total: 0, reviewed: 0 },
  runs_24h: {},
  flow_runs_24h: 0,
  recent_runs: [],
  waiting: { approvals_for_me: 0, deploy_requests_for_me: 0, open_function_requests: 0, fulfilled_function_requests: 0 },
  people: { users: 1, supervisors: 0, ai_tokens: 0, ai_operator_tokens: 0, ai_supervisor_tokens: 0 },
  ai_configured: false,
  approval_free_max: "warning",
  me: { name: "admin", role: "admin", permissions: [] },
};

describe("errors are surfaced, not disguised", () => {
  const fetchMock = vi.fn<typeof fetch>();
  beforeEach(() => {
    vi.stubGlobal("fetch", fetchMock);
    fetchMock.mockReset();
    window.location.hash = "";
  });
  afterEach(() => vi.unstubAllGlobals());

  it("Overview says the host list failed instead of 'No hosts'", async () => {
    fetchMock.mockImplementation(async (input) => (String(input) === "/api/overview" ? json(OVERVIEW) : boom()));
    renderUi(<OverviewPage me={ME} route={parseHash("#overview")} />);
    expect(await screen.findByText(/Could not load hosts: database is locked/)).toBeInTheDocument();
    expect(screen.queryByText(/No hosts connected yet/)).toBeNull();
    fetchMock.mockImplementation(async (input) => (String(input) === "/api/overview" ? json(OVERVIEW) : json([])));
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText(/No hosts connected yet/)).toBeInTheDocument();
  });

  it("NotificationBell keeps the unread count when marking read fails", async () => {
    const feed: FeedResponse = {
      events: [{ id: 10, kind: "approval", level: "warning", title: "Run needs approval", link: "approvals/1", count: 1, ms: Date.now() }],
      unread: 2,
      read_upto: 8,
      next_since: 10,
    };
    fetchMock.mockImplementation(async (_input, init) => (init?.method === "POST" ? boom() : json(feed)));
    renderUi(<NotificationBell me={ME} />);
    expect(await screen.findByTestId("bell-unread")).toHaveTextContent("2");
    fireEvent.click(screen.getByRole("button", { name: "Notifications, 2 unread" }));
    expect(await screen.findByText(/Could not mark notifications read: database is locked/)).toBeInTheDocument();
    expect(screen.getByTestId("bell-unread")).toHaveTextContent("2");
  });

  it("NotificationBell says the feed failed instead of 'Nothing yet'", async () => {
    fetchMock.mockImplementation(async () => boom());
    renderUi(<NotificationBell me={ME} />);
    fireEvent.click(screen.getByRole("button", { name: "Notifications" }));
    expect(await screen.findByText(/Could not load notifications: database is locked/)).toBeInTheDocument();
    expect(screen.queryByText(/Nothing yet/)).toBeNull();
  });

  it("Help never substitutes 'minor' when the approval threshold cannot be read", async () => {
    fetchMock.mockImplementation(async (input) => (String(input) === "/api/overview" ? boom() : json({})));
    renderUi(<HelpPage me={ME} route={parseHash("#help/overview")} />);
    expect(await screen.findByText(/Approval threshold unavailable/)).toBeInTheDocument();
    expect(screen.queryByText(/above minor/)).toBeNull();
  });

  it("Approval help reports the failed threshold lookup instead of 'minor'", async () => {
    fetchMock.mockImplementation(async (input) => (String(input) === "/api/overview" ? boom() : json({}, 404)));
    renderUi(<HelpPage me={ME} route={parseHash("#help/approval")} />);
    expect(await screen.findByText(/Could not load the current approval threshold: database is locked/)).toBeInTheDocument();
    expect(screen.getByText("Severity at or below (unavailable)?")).toBeInTheDocument();
    expect(screen.queryByText(/at or below minor/)).toBeNull();
  });

  it("AuthGate shows an error with Retry on 5xx from /api/me, and the login form only on 401", async () => {
    let meStatus = 500;
    fetchMock.mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/setup") return json({ needs_setup: false, code_required: false, min_password_length: 8 });
      if (url === "/api/me") return meStatus === 200 ? json(ME) : json({ error: meStatus === 401 ? "unauthorized" : "database is locked" }, meStatus);
      return json({});
    });
    renderUi(<AuthGate>{() => <div>signed in</div>}</AuthGate>);
    expect(await screen.findByText(/Could not reach VIRCA: database is locked/)).toBeInTheDocument();
    expect(screen.queryByLabelText(/password/i)).toBeNull();

    meStatus = 200;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("signed in")).toBeInTheDocument();
  });

  it("AuthGate treats a network failure as an error, not as signed out", async () => {
    fetchMock.mockImplementation(async () => {
      throw new TypeError("Failed to fetch");
    });
    renderUi(<AuthGate>{() => <div>signed in</div>}</AuthGate>);
    expect(await screen.findByText(/Could not reach VIRCA: Failed to fetch/)).toBeInTheDocument();
  });

  it("AuthGate shows the login form on 401", async () => {
    fetchMock.mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/setup") return json({ needs_setup: false, code_required: false, min_password_length: 8 });
      return json({ error: "unauthorized" }, 401);
    });
    renderUi(<AuthGate>{() => <div>signed in</div>}</AuthGate>);
    await waitFor(() => expect(screen.getAllByLabelText(/password/i).length).toBeGreaterThan(0));
    expect(screen.queryByText(/Could not reach VIRCA/)).toBeNull();
  });
});
